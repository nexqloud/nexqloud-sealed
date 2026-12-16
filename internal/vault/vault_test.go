package vault

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestWrapUnwrapRoundTrip(t *testing.T) {
	priv, err := NewSealKey()
	if err != nil {
		t.Fatal(err)
	}
	env, err := WrapKey(priv.PublicKey(), []byte("sk_test_secret"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnwrapKey(priv, env)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "sk_test_secret" {
		t.Fatalf("got %q", got)
	}
}

func TestUnwrapRejectsWrongSchema(t *testing.T) {
	priv, err := NewSealKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapKey(priv, []byte(`{"schema":"other"}`)); err == nil {
		t.Fatal("expected error for unknown schema")
	}
}

func TestSealAndSwap(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"auth": r.Header.Get("Authorization"),
			"path": r.URL.Path,
		})
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	host := u.Host

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	v.httpClient = upstream.Client()

	pub, err := ParseSealPublicKey(v.SealPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	env := wrapTestKey(t, pub, "acct1", []string{"stripe", host}, "sk_test_secret")


	keyID, err := v.SealKey("acct1", "stripe", env)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if keyID == "" {
		t.Fatal("empty key id")
	}

	result, err := v.Swap(context.Background(), "acct1", "stripe", http.MethodPost, host, "/v1/refunds", map[string]string{"Content-Type": "application/json"}, []byte(`{"amount":40}`), "rulesethash")
	if err != nil {
		t.Fatalf("swap: %v", err)
	}
	if result.Status != http.StatusOK {
		t.Fatalf("status = %d", result.Status)
	}

	var echoed struct {
		Auth string `json:"auth"`
	}
	if err := json.Unmarshal(result.Body, &echoed); err != nil {
		t.Fatal(err)
	}
	if echoed.Auth != "Bearer sk_test_secret" {
		t.Fatalf("auth = %q", echoed.Auth)
	}

	if !VerifySwapReceipt(result.Receipt) {
		t.Fatal("receipt failed to verify")
	}
	if result.Receipt.Package["service"] != "stripe" {
		t.Fatalf("receipt service = %v", result.Receipt.Package["service"])
	}
	if result.Receipt.Package["decision"] != DecisionAllow {
		t.Fatalf("receipt decision = %v", result.Receipt.Package["decision"])
	}
	if result.Receipt.Package["rule_set_hash"] != "rulesethash" {
		t.Fatalf("receipt rule_set_hash = %v", result.Receipt.Package["rule_set_hash"])
	}
}

func TestSwapUnknownKeyID(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Swap(context.Background(), "nope", "nope", http.MethodGet, "example.com", "/", nil, nil, ""); err == nil {
		t.Fatal("expected error for unknown account/service")
	}
}

func TestAttestationExposesSealKey(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	att, err := v.Attestation(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if att["seal_pubkey"] == "" {
		t.Fatal("attestation missing seal_pubkey")
	}
	if att["signing_pubkey"] == "" {
		t.Fatal("attestation missing signing_pubkey")
	}
	if att["dev"] != true {
		t.Fatal("expected dev mode attestation")
	}
}
