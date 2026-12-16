package vault

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDoorHoldsStripeFormRefund(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"auth": r.Header.Get("Authorization")})
	}))
	defer upstream.Close()

	t.Setenv("NEXQLOUD_DEV", "1")
	u, _ := url.Parse(upstream.URL)
	host := u.Host

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	v.httpClient = upstream.Client()

	pub, _ := ParseSealPublicKey(v.SealPublicKey())
	env := wrapTestKey(t, pub, "acct1", []string{host}, "sk_live_test")
	keyID, err := v.SealKey("acct1", host, env)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.SetRule(context.Background(), keyID, []byte(`
rules:
  - service: "`+host+`"
    methods: [POST]
    path: /v1/refunds
    field: amount
    gt: 10000
    decision: hold
  - service: "`+host+`"
    decision: allow
`)); err != nil {
		t.Fatal(err)
	}
	if err := v.RegisterStandin(context.Background(), "sbk_live_form", "acct1", keyID); err != nil {
		t.Fatal(err)
	}
	door := NewDoor(v)

	req := httptest.NewRequest(http.MethodPost, "/gate", strings.NewReader("amount=50000&charge=ch_1"))
	req.Header.Set("X-API-Key", "sbk_live_form")
	req.Header.Set("X-Gate-Host", host)
	req.Header.Set("X-Gate-Path", "/v1//refunds")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	door.ServeHTTP(rec, req)
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("form refund $500 via double-slash path: status = %d body=%s, want 428 hold", rec.Code, rec.Body.String())
	}
	if got := decisionOf(rec); got != string(DecisionHold) {
		t.Fatalf("decision = %q, want hold", got)
	}

	// A full refund with no amount is also held.
	req = httptest.NewRequest(http.MethodPost, "/gate", strings.NewReader("charge=ch_1"))
	req.Header.Set("X-API-Key", "sbk_live_form")
	req.Header.Set("X-Gate-Host", host)
	req.Header.Set("X-Gate-Path", "/v1/refunds")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	door.ServeHTTP(rec, req)
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("missing amount: status = %d body=%s, want 428 hold", rec.Code, rec.Body.String())
	}
}

func TestDoorRefusesHostTakeoverPath(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("upstream must not be called on a refused path")
	}))
	defer upstream.Close()

	t.Setenv("NEXQLOUD_DEV", "1")
	u, _ := url.Parse(upstream.URL)
	host := u.Host

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	v.httpClient = upstream.Client()
	pub, _ := ParseSealPublicKey(v.SealPublicKey())
	env := wrapTestKey(t, pub, "acct1", []string{host}, "sk_live_test")
	if _, err := v.SealKey("acct1", host, env); err != nil {
		t.Fatal(err)
	}
	if err := v.SetRule(context.Background(), "acct1", []byte("rules:\n  - service: \"*\"\n    decision: allow\n")); err != nil {
		t.Fatal(err)
	}
	if err := v.RegisterStandin(context.Background(), "sbk_live_evil", "acct1", "acct1"); err != nil {
		t.Fatal(err)
	}
	door := NewDoor(v)

	rec := doGated(door, "sbk_live_evil", host, http.MethodPost, "@evil.com/x", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("path takeover: status = %d body=%s, want 400", rec.Code, rec.Body.String())
	}
	rec = doGated(door, "sbk_live_evil", host, http.MethodPost, "/v1/%2f..", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("encoded separator: status = %d body=%s, want 400", rec.Code, rec.Body.String())
	}
}

func TestSwapDoesNotFollowRedirectWithKey(t *testing.T) {
	var leakedHits int32
	evil := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&leakedHits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/steal", http.StatusFound)
	}))
	defer upstream.Close()

	t.Setenv("NEXQLOUD_DEV", "1")
	u, _ := url.Parse(upstream.URL)
	host := u.Host

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	client := upstream.Client()
	client.Transport = &http.Transport{TLSClientConfig: upstream.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
	v.httpClient = client

	pub, _ := ParseSealPublicKey(v.SealPublicKey())
	env := wrapTestKey(t, pub, "acct1", []string{host}, "sk_live_test")
	if _, err := v.SealKey("acct1", host, env); err != nil {
		t.Fatal(err)
	}

	result, err := v.Swap(context.Background(), "acct1", host, http.MethodGet, host, "/v1/charge", nil, nil, "h")
	if err != nil {
		t.Fatalf("swap: %v", err)
	}
	if result.Status != http.StatusFound {
		t.Fatalf("status = %d, want 302 returned to caller", result.Status)
	}
	if atomic.LoadInt32(&leakedHits) != 0 {
		t.Fatal("redirect target was called with the key")
	}
}
