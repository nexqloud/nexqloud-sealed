package vault

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type publicUpstream struct {
	mu     sync.Mutex
	auth   []string
	uri    []string
	leaked []string
}

func newPublicUpstream(t *testing.T, secretKey string) (*httptest.Server, *publicUpstream, string) {
	t.Helper()
	log := &publicUpstream{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.mu.Lock()
		log.auth = append(log.auth, r.Header.Get("Authorization"))
		log.uri = append(log.uri, r.URL.RequestURI())
		for name, values := range r.Header {
			for _, v := range values {
				if strings.Contains(v, secretKey) {
					log.leaked = append(log.leaked, name)
				}
			}
		}
		log.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return srv, log, u.Host
}

func (u *publicUpstream) last() (string, string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.auth) == 0 {
		return "", ""
	}
	return u.auth[len(u.auth)-1], u.uri[len(u.uri)-1]
}

func (u *publicUpstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.auth)
}

func TestPublicDoorKeyPlacement(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	t.Setenv("NEXQLOUD_GATE_PUBLIC_HOST", "gate.test.example")
	const realKey = "sk_live_real"
	const gateKey = "sbg_test_public_door"

	upstream, log, host := newPublicUpstream(t, gateKey)
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	v.httpClient = upstream.Client()
	sealNamedSecret(t, v, "acct1", host, "stripe", realKey)
	if err := v.ReplaceGateKeys(context.Background(), "acct1", "bot-1", []GateKeyInput{{Hash: gateKeyHash(gateKey)}}); err != nil {
		t.Fatal(err)
	}
	handler := NewPublicListener(NewDoor(v), "gate.test.example", nil, nil)

	cases := []struct {
		name string
		auth func(*http.Request)
	}{
		{"bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+gateKey) }},
		{"api-key", func(r *http.Request) { r.Header.Set("X-Api-Key", gateKey) }},
		{"basic-username", func(r *http.Request) { r.SetBasicAuth(gateKey, "") }},
		{"basic-password", func(r *http.Request) { r.SetBasicAuth("", gateKey) }},
	}
	for _, tc := range cases {
		before := log.count()
		req := httptest.NewRequest(http.MethodPost, "/s/stripe/v1/charges?limit=3", strings.NewReader(`{"amount":40}`))
		req.Host = "gate.test.example"
		tc.auth(req)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, body = %s", tc.name, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("SealedBox-Decision"); got != string(DecisionAllow) {
			t.Fatalf("%s: decision header = %q", tc.name, got)
		}
		if rec.Header().Get("X-Gate-Receipt") == "" {
			t.Fatalf("%s: missing receipt header", tc.name)
		}
		if log.count() != before+1 {
			t.Fatalf("%s: upstream calls = %d, want %d", tc.name, log.count(), before+1)
		}
		auth, uri := log.last()
		if auth != "Bearer "+realKey {
			t.Fatalf("%s: upstream auth = %q", tc.name, auth)
		}
		if uri != "/v1/charges?limit=3" {
			t.Fatalf("%s: upstream uri = %q", tc.name, uri)
		}
		log.mu.Lock()
		leaked := append([]string(nil), log.leaked...)
		log.mu.Unlock()
		if len(leaked) > 0 {
			t.Fatalf("%s: gate key reached upstream in headers %v", tc.name, leaked)
		}
	}

	before := log.count()
	req := httptest.NewRequest(http.MethodGet, "/s/stripe/v1/charges", nil)
	req.Host = "gate.test.example"
	req.Header.Set("X-Api-Key", gateKey)
	req.Header.Set("Authorization", "Bearer sbg_test_another")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || log.count() != before {
		t.Fatalf("two different keys: status = %d, upstream delta = %d", rec.Code, log.count()-before)
	}

	body := &countingBody{}
	req = httptest.NewRequest(http.MethodPost, "/s/stripe/v1/charges", nil)
	req.Host = "gate.test.example"
	req.Body = body
	req.Header.Set("Authorization", "Bearer sbg_test_unknown")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown key: status = %d", rec.Code)
	}
	if body.reads != 0 {
		t.Fatalf("unknown key read the body %d times", body.reads)
	}
	if rec.Header().Get("X-Gate-Receipt") != "" {
		t.Fatal("unknown key signed a receipt")
	}
}

type countingBody struct {
	reads int
}

func (b *countingBody) Read([]byte) (int, error) {
	b.reads++
	return 0, io.EOF
}

func (b *countingBody) Close() error { return nil }

func TestPublicListenerHostFormAndRouting(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	t.Setenv("NEXQLOUD_GATE_PUBLIC_HOST", "gate.test.example")
	const realKey = "sk_live_hostform"
	const gateKey = "sbg_test_hostform"

	upstream, log, host := newPublicUpstream(t, gateKey)
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	v.httpClient = upstream.Client()
	sealNamedSecret(t, v, "acct1", host, "stripe", realKey)
	if err := v.ReplaceGateKeys(context.Background(), "acct1", "bot-1", []GateKeyInput{{Hash: gateKeyHash(gateKey)}}); err != nil {
		t.Fatal(err)
	}
	health := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	attest := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler := NewPublicListener(NewDoor(v), "gate.test.example", health, attest)

	req := httptest.NewRequest(http.MethodGet, "/v1/charges", nil)
	req.Host = "stripe.gate.test.example"
	req.Header.Set("X-Api-Key", gateKey)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("host form: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	auth, uri := log.last()
	if auth != "Bearer "+realKey || uri != "/v1/charges" {
		t.Fatalf("host form upstream auth = %q, uri = %q", auth, uri)
	}
	if rec.Header().Get("SealedBox-Decision") != string(DecisionAllow) {
		t.Fatalf("host form decision header = %q", rec.Header().Get("SealedBox-Decision"))
	}

	for _, path := range []string{"/v1/rules", "/gate"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "gate.test.example"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("public listener %s: status = %d, want 404", path, rec.Code)
		}
	}

	req = httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Host = "gate.test.example"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/health status = %d", rec.Code)
	}
}

func TestPublicCertRejectsForeignKey(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	t.Setenv("NEXQLOUD_GATE_PUBLIC_HOST", "gate.test.example")
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}

	csrPEM, err := v.PublicTLSCSR()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatal("CSR is not a PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(csr.DNSNames) != 2 || csr.DNSNames[0] != "gate.test.example" || csr.DNSNames[1] != "*.gate.test.example" {
		t.Fatalf("CSR names = %v", csr.DNSNames)
	}

	cfg := v.PublicListenerTLSConfig()
	if cert, err := cfg.GetCertificate(nil); err != nil || cert != nil {
		t.Fatalf("before install: cert = %v, err = %v", cert, err)
	}

	foreign, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.SetPublicTLSCert(selfSignedChain(t, foreign)); err == nil {
		t.Fatal("a chain for another key must be refused")
	}
	if cert, err := cfg.GetCertificate(nil); err != nil || cert != nil {
		t.Fatalf("after refused install: cert = %v, err = %v", cert, err)
	}

	own, err := v.publicTLSKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.SetPublicTLSCert(selfSignedChain(t, own)); err != nil {
		t.Fatalf("chip key chain refused: %v", err)
	}
	if cert, err := cfg.GetCertificate(nil); err != nil || cert == nil {
		t.Fatalf("after install: cert = %v, err = %v", cert, err)
	}
}

func selfSignedChain(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "gate.test.example"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"gate.test.example", "*.gate.test.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
