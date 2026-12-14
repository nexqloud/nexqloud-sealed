package vault

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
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
	var key crypto.Signer
	switch k := mustParseKey(kb.Bytes); v := k.(type) {
	case crypto.Signer:
		key = v
	case nil:
		return nil, errors.New("unsupported gate CA key")
	default:
		return nil, errors.New("gate CA key is not a signer")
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
	// The leaf chain must carry the CA so clients that only have the CA still
	// verify a full path when the CA is an intermediate.
	cert.Certificate = append(cert.Certificate, c.cert.Raw)
	cert.Leaf, _ = x509.ParseCertificate(der)

	c.mu.Lock()
	c.cache[host] = leafCert{cert: cert, exp: exp}
	c.mu.Unlock()
	return cert, nil
}

// SOCKS is the agent's entry point: a SOCKS5 server that ends TLS for the
// requested hostname (minting a certificate from the gate CA), reads the HTTP
// request and hands it to the gate door. The agent's client never knows.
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
	_ = conn.SetDeadline(time.Time{})

	br, err := s.negotiate(conn)
	if err != nil {
		return
	}
	bc := &bufferedConn{Conn: conn, r: br}

	tlsConn := tls.Server(bc, &tls.Config{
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
	host := strings.ToLower(strings.TrimSpace(tlsConn.ConnectionState().ServerName))
	if host == "" {
		return
	}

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
	_ = srv.Serve(&oneConnListener{conn: tlsConn, addr: conn.LocalAddr(), done: done})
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
// CONNECT request. Any target is accepted here because the gate — not this
// server — dials the upstream; the target hostname comes from TLS SNI.
func (s *SOCKS) negotiate(conn net.Conn) (*bufio.Reader, error) {
	br := bufio.NewReader(conn)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return nil, err
	}
	if hdr[0] != 0x05 {
		return nil, errors.New("not socks5")
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return nil, err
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
		return nil, errors.New("no acceptable auth method")
	}
	if _, err := conn.Write([]byte{0x05, chosen}); err != nil {
		return nil, err
	}
	if needAuth {
		if err := s.authRFC1929(conn, br); err != nil {
			return nil, err
		}
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return nil, err
	}
	if req[0] != 0x05 {
		return nil, errors.New("bad request version")
	}
	if req[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return nil, errors.New("only CONNECT is supported")
	}
	switch req[3] {
	case 0x01:
		if _, err := io.ReadFull(br, make([]byte, 4+2)); err != nil {
			return nil, err
		}
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(br, lb); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(br, make([]byte, int(lb[0])+2)); err != nil {
			return nil, err
		}
	case 0x04:
		if _, err := io.ReadFull(br, make([]byte, 16+2)); err != nil {
			return nil, err
		}
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return nil, errors.New("unsupported address type")
	}
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return nil, err
	}
	return br, nil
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

// bufferedConn keeps bytes already read by the SOCKS handshake available to
// the TLS layer.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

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
