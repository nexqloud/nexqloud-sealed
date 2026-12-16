package vault

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testGateCA(t *testing.T) ([]byte, []byte, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 96))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "SealedBox Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certPEM, keyPEM, pool
}

func socksAuth(conn net.Conn, user, pass string) error {
	_, err := conn.Write([]byte{0x05, 0x01, 0x02})
	if err != nil {
		return err
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(conn, rep); err != nil {
		return err
	}
	if rep[0] != 0x05 || rep[1] != 0x02 {
		return fmt.Errorf("bad method reply %v", rep)
	}
	msg := []byte{0x01, byte(len(user))}
	msg = append(msg, user...)
	msg = append(msg, byte(len(pass)))
	msg = append(msg, pass...)
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, rep); err != nil {
		return err
	}
	if rep[1] != 0x00 {
		return fmt.Errorf("auth rejected %v", rep)
	}
	return nil
}

func socksConnect(conn net.Conn, host string, port int) error {
	msg := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	msg = append(msg, host...)
	msg = append(msg, byte(port>>8), byte(port))
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(conn, rep); err != nil {
		return err
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		return fmt.Errorf("connect rejected %v", rep)
	}
	return nil
}

func TestSOCKSGateEndToEnd(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"auth": r.Header.Get("Authorization"),
			"path": r.URL.Path,
		})
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	v.httpClient = &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test upstream
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, u.Host)
		},
	}}

	host := "api.stripe.com"
	pub, err := ParseSealPublicKey(v.SealPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	env := wrapTestKey(t, pub, "acct1", []string{host}, "real-key-value-123")
	keyID, err := v.SealKey("acct1", host, env)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if err := v.SetRule(context.Background(), keyID, []byte("rules:\n  - service: \"*\"\n    decision: allow\n")); err != nil {
		t.Fatalf("set rule: %v", err)
	}
	if err := v.RegisterStandin(context.Background(), "sbk_live_testkey", "acct1", keyID); err != nil {
		t.Fatalf("register standin: %v", err)
	}

	certPEM, keyPEM, pool := testGateCA(t)
	ca, err := NewGateCA(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	socks := NewSOCKS(ca, NewDoor(v), "user", "pass")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = socks.Serve(ln) }()
	defer ln.Close()

	dial := func() net.Conn {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if err := socksAuth(c, "user", "pass"); err != nil {
			t.Fatalf("socks auth: %v", err)
		}
		if err := socksConnect(c, host, 443); err != nil {
			t.Fatalf("socks connect: %v", err)
		}
		tc := tls.Client(c, &tls.Config{ServerName: host, RootCAs: pool, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			t.Fatalf("tls handshake: %v", err)
		}
		return tc
	}

	conn := dial()
	defer conn.Close()
	body := `{"amount":40}`
	req := fmt.Sprintf("POST /v1/refunds HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer sbk_live_testkey\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		host, len(body), body)
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.StatusCode, respBody)
	}
	if resp.Header.Get("X-Gate-Receipt") == "" {
		t.Fatal("missing receipt header")
	}
	if !strings.Contains(string(respBody), "Bearer real-key-value-123") {
		t.Fatalf("upstream did not receive the real key: %s", respBody)
	}

	// A request without a stand-in key is refused before reaching the door.
	conn2 := dial()
	defer conn2.Close()
	noKey := fmt.Sprintf("POST /v1/refunds HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", host)
	if _, err := conn2.Write([]byte(noKey)); err != nil {
		t.Fatal(err)
	}
	resp2, err := http.ReadResponse(bufio.NewReader(conn2), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no-standin status = %d", resp2.StatusCode)
	}
}

func TestSOCKSPassThroughUngatedHost(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("pong"))
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	_, portStr, _ := net.SplitHostPort(u.Host)
	var port int
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, _ := testGateCA(t)
	ca, err := NewGateCA(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	socks := NewSOCKS(ca, NewDoor(v), "user", "pass")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = socks.Serve(ln) }()
	defer ln.Close()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := socksAuth(c, "user", "pass"); err != nil {
		t.Fatal(err)
	}
	if err := socksConnect(c, "127.0.0.1", port); err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test upstream
	if err := tc.Handshake(); err != nil {
		t.Fatalf("tls handshake: %v", err)
	}
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", u.Host)
	if _, err := tc.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "pong" {
		t.Fatalf("pass-through got %d %q", resp.StatusCode, body)
	}
}

func TestDoorPushesReceiptPing(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	pings := make(chan ReceiptPing, 1)
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p ReceiptPing
		_ = json.NewDecoder(r.Body).Decode(&p)
		if r.Header.Get("X-Ingest-Token") != "tok" {
			t.Errorf("bad ingest token %q", r.Header.Get("X-Ingest-Token"))
		}
		pings <- p
		w.WriteHeader(http.StatusNoContent)
	}))
	defer recv.Close()

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	v.SetIngest(recv.URL, "tok")
	pub, _ := ParseSealPublicKey(v.SealPublicKey())
	env := wrapTestKey(t, pub, "acct1", []string{"api.stripe.com"}, "k")
	keyID, _ := v.SealKey("acct1", "api.stripe.com", env)
	_ = v.SetRule(context.Background(), keyID, []byte("rules:\n  - decision: deny\n"))
	_ = v.RegisterStandin(context.Background(), "sbk_live_x", "acct1", keyID)
	door := NewDoor(v)
	doGated(door, "sbk_live_x", "api.stripe.com", http.MethodPost, "/v1/refunds", "{}")
	select {
	case p := <-pings:
		if p.Decision != "deny" || p.AccountID != "acct1" || p.Service != "api.stripe.com" || p.Method != "POST" {
			t.Fatalf("ping = %+v", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no receipt ping arrived")
	}
}
