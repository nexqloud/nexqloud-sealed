package vault

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GateCA mints short-lived leaf certificates for gated hostnames from one
// SealedBox CA. The CA key never leaves the vault; leaf keys are per host and
// cached briefly so a busy host is not re-signed on every connection.
type GateCA struct {
	cert *x509.Certificate
	key  crypto.Signer

	mu    sync.Mutex
	cache map[string]leafCert
}

type leafCert struct {
	cert tls.Certificate
	exp  time.Time
}

func NewGateCA(certPEM, keyPEM []byte) (*GateCA, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return nil, errors.New("gate CA cert is not PEM")
	}
	caCert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse gate CA cert: %w", err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("gate CA key is not PEM")
	}
	key, ok := mustParseKey(kb.Bytes).(crypto.Signer)
	if !ok || key == nil {
		return nil, errors.New("gate CA key is not a supported signer")
	}
	return &GateCA{cert: caCert, key: key, cache: map[string]leafCert{}}, nil
}

func mustParseKey(der []byte) any {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return k
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k
	}
	return nil
}

const leafTTL = 12 * time.Hour

func (c *GateCA) CertFor(host string, now time.Time) (tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return tls.Certificate{}, errors.New("empty hostname")
	}
	c.mu.Lock()
	if lc, ok := c.cache[host]; ok && lc.exp.After(now.Add(time.Minute)) {
		c.mu.Unlock()
		return lc.cert, nil
	}
	c.mu.Unlock()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	exp := now.Add(leafTTL)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     exp,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &leafKey.PublicKey, c.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert.Certificate = append(cert.Certificate, c.cert.Raw)
	cert.Leaf, _ = x509.ParseCertificate(der)

	c.mu.Lock()
	c.cache[host] = leafCert{cert: cert, exp: exp}
	c.mu.Unlock()
	return cert, nil
}

// SOCKS is the agent's entry point: a SOCKS5 server that ends TLS for gated
// hostnames (minting a certificate from the gate CA) and hands the HTTP request
// to the gate door; traffic to any other host is passed through untouched.
type SOCKS struct {
	CA   *GateCA
	Door *Door
	User string
	Pass string
}

func NewSOCKS(ca *GateCA, door *Door, user, pass string) *SOCKS {
	return &SOCKS{CA: ca, Door: door, User: user, Pass: pass}
}

func (s *SOCKS) Serve(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(conn)
	}
}

func (s *SOCKS) handle(conn net.Conn) {
	defer conn.Close()

	targetHost, targetPort, br, err := s.negotiate(conn)
	if err != nil {
		return
	}

	bc := &bufferedConn{Conn: conn, r: br}
	sni, first, err := peekClientHelloSNI(bc)
	if err != nil {
		return
	}
	if n := bc.Buffered(); n > 0 {
		extra := make([]byte, n)
		if _, err := io.ReadFull(bc, extra); err != nil {
			return
		}
		first = append(first, extra...)
	}

	host := sni
	if host == "" {
		host = targetHost
	}
	gated := s.Door != nil && s.Door.vault != nil && s.Door.vault.IsGatedHost(context.Background(), host)
	if !gated {
		s.passThrough(conn, targetHost, targetPort, first)
		return
	}
	if sni == "" {
		return
	}

	tlsConn := tls.Server(&replayConn{Conn: conn, buf: first}, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if chi.ServerName == "" {
				return nil, errors.New("sni required")
			}
			c, err := s.CA.CertFor(chi.ServerName, time.Now())
			if err != nil {
				return nil, err
			}
			return &c, nil
		},
	})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	gatedHost := strings.ToLower(strings.TrimSpace(tlsConn.ConnectionState().ServerName))
	if gatedHost == "" {
		return
	}
	s.serveGated(conn, tlsConn, gatedHost)
}

func (s *SOCKS) serveGated(raw net.Conn, tlsConn *tls.Conn, host string) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		standin := standinKey(r.Header)
		if standin == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"standin_required"}`))
			return
		}
		dr := r.Clone(r.Context())
		dr.Header.Set("X-API-Key", standin)
		dr.Header.Set("X-Gate-Host", host)
		dr.Header.Set("X-Gate-Path", r.URL.RequestURI())
		s.Door.ServeHTTP(w, dr)
	})
	srv := &http.Server{Handler: handler}
	done := make(chan struct{})
	var once sync.Once
	closeDone := func() { once.Do(func() { close(done) }) }
	srv.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateClosed || st == http.StateHijacked {
			closeDone()
		}
	}
	_ = srv.Serve(&oneConnListener{conn: tlsConn, addr: raw.LocalAddr(), done: done})
	<-done
}

func (s *SOCKS) passThrough(conn net.Conn, host string, port int, first []byte) {
	if host == "" || port == 0 {
		return
	}
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 15*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()
	if len(first) > 0 {
		if _, err := upstream.Write(first); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, conn)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, upstream)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
}

func standinKey(h http.Header) string {
	if k := strings.TrimSpace(h.Get("X-Api-Key")); strings.HasPrefix(k, "sbk_") {
		return k
	}
	auth := strings.TrimSpace(h.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		if k := strings.TrimSpace(auth[7:]); strings.HasPrefix(k, "sbk_") {
			return k
		}
	}
	return ""
}

// negotiate runs the SOCKS5 greeting, optional username/password auth and the
// CONNECT request, returning the CONNECT target. No upstream is dialed here.
func (s *SOCKS) negotiate(conn net.Conn) (string, int, *bufio.Reader, error) {
	br := bufio.NewReader(conn)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return "", 0, nil, err
	}
	if hdr[0] != 0x05 {
		return "", 0, nil, errors.New("not socks5")
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return "", 0, nil, err
	}
	needAuth := s.User != "" || s.Pass != ""
	chosen := byte(0x00)
	if needAuth {
		chosen = 0x02
	}
	offered := false
	for _, m := range methods {
		if m == chosen {
			offered = true
		}
	}
	if !offered {
		_, _ = conn.Write([]byte{0x05, 0xff})
		return "", 0, nil, errors.New("no acceptable auth method")
	}
	if _, err := conn.Write([]byte{0x05, chosen}); err != nil {
		return "", 0, nil, err
	}
	if needAuth {
		if err := s.authRFC1929(conn, br); err != nil {
			return "", 0, nil, err
		}
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return "", 0, nil, err
	}
	if req[0] != 0x05 {
		return "", 0, nil, errors.New("bad request version")
	}
	if req[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return "", 0, nil, errors.New("only CONNECT is supported")
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", 0, nil, err
		}
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			return "", 0, nil, err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return "", 0, nil, err
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", 0, nil, err
		}
		host = net.IP(b).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return "", 0, nil, errors.New("unsupported address type")
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return "", 0, nil, err
	}
	port := int(binary.BigEndian.Uint16(pb))
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return "", 0, nil, err
	}
	return host, port, br, nil
}

func (s *SOCKS) authRFC1929(conn net.Conn, br *bufio.Reader) error {
	ver := make([]byte, 1)
	if _, err := io.ReadFull(br, ver); err != nil {
		return err
	}
	if ver[0] != 0x01 {
		return errors.New("bad auth version")
	}
	ulen := make([]byte, 1)
	if _, err := io.ReadFull(br, ulen); err != nil {
		return err
	}
	user := make([]byte, int(ulen[0]))
	if _, err := io.ReadFull(br, user); err != nil {
		return err
	}
	plen := make([]byte, 1)
	if _, err := io.ReadFull(br, plen); err != nil {
		return err
	}
	pass := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(br, pass); err != nil {
		return err
	}
	if string(user) != s.User || string(pass) != s.Pass {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return errors.New("bad credentials")
	}
	_, err := conn.Write([]byte{0x01, 0x00})
	return err
}

// peekClientHelloSNI reads the first TLS record (if any) and returns the SNI
// from the ClientHello together with every byte read, so the same bytes can be
// replayed to either the TLS server or the upstream host.
func peekClientHelloSNI(r io.Reader) (string, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return "", hdr[:0], err
	}
	if hdr[0] != 0x16 {
		return "", hdr, nil
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n <= 0 || n > 65535 {
		return "", hdr, nil
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return "", hdr, err
	}
	all := append(append([]byte{}, hdr...), body...)
	return parseSNI(body), all, nil
}

func parseSNI(body []byte) string {
	if len(body) < 4+2+32 || body[0] != 0x01 {
		return ""
	}
	p := 4 + 2 + 32
	if p+1 > len(body) {
		return ""
	}
	p += 1 + int(body[p])
	if p+2 > len(body) {
		return ""
	}
	p += 2 + int(binary.BigEndian.Uint16(body[p:p+2]))
	if p+1 > len(body) {
		return ""
	}
	p += 1 + int(body[p])
	if p+2 > len(body) {
		return ""
	}
	extLen := int(binary.BigEndian.Uint16(body[p : p+2]))
	p += 2
	end := p + extLen
	if end > len(body) {
		end = len(body)
	}
	for p+4 <= end {
		et := binary.BigEndian.Uint16(body[p : p+2])
		el := int(binary.BigEndian.Uint16(body[p+2 : p+4]))
		p += 4
		if p+el > end {
			break
		}
		if et == 0x0000 && el >= 5 {
			d := body[p : p+el]
			typ := d[2]
			nl := int(binary.BigEndian.Uint16(d[3:5]))
			if typ == 0 && 5+nl <= len(d) {
				return string(d[5 : 5+nl])
			}
			return ""
		}
		p += el
	}
	return ""
}

// replayConn serves already-read bytes first, then the underlying connection.
type replayConn struct {
	net.Conn
	buf []byte
}

func (c *replayConn) Read(p []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// bufferedConn keeps bytes already read by the SOCKS handshake available.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *bufferedConn) Buffered() int              { return c.r.Buffered() }

// oneConnListener lets http.Serve drive one accepted connection, and blocks
// until that connection is finished (done is closed by the server's ConnState
// hook) so the caller does not close the connection while it is in use.
type oneConnListener struct {
	conn   net.Conn
	addr   net.Addr
	accept bool
	done   chan struct{}
	mu     sync.Mutex
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.accept {
		l.accept = true
		l.mu.Unlock()
		return l.conn, nil
	}
	l.mu.Unlock()
	<-l.done
	return nil, io.EOF
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.addr }
