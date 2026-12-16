package vault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestDoorSignsDecisionReceipts(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	host := u.Host

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	v.httpClient = upstream.Client()
	pub, _ := ParseSealPublicKey(v.SealPublicKey())
	env, err := WrapSealedKey(pub, SealedKeyPayload{AccountID: "acct1", Hosts: []string{host}, Auth: AuthSpec{Kind: "bearer"}, Key: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.SealKey("acct1", host, env); err != nil {
		t.Fatal(err)
	}
	if err := v.SetRule(context.Background(), "acct1", []byte(`rules:
  - service: "*"
    methods: [POST]
    path: /v1/refunds
    field: amount
    gt: 10000
    decision: hold
  - service: "*"
    decision: allow
`)); err != nil {
		t.Fatal(err)
	}
	if err := v.RegisterStandin(context.Background(), "sbk_live_dec", "acct1", "acct1"); err != nil {
		t.Fatal(err)
	}
	door := NewDoor(v)

	// Hold: signed decision receipt, key_used false, sequence 1.
	rec := doGated(door, "sbk_live_dec", host, http.MethodPost, "/v1/refunds", `{"amount":50000}`)
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("hold status = %d", rec.Code)
	}
	checkReceipt := func(rec *httptest.ResponseRecorder, wantDecision string, wantSeq float64) {
		h := rec.Header().Get("X-Gate-Receipt")
		if h == "" {
			t.Fatalf("missing X-Gate-Receipt for %s", wantDecision)
		}
		raw, err := base64.StdEncoding.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		var r SwapReceipt
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		if !VerifySwapReceipt(r) {
			t.Fatalf("decision receipt signature does not verify")
		}
		if r.Package["decision"] != wantDecision {
			t.Fatalf("decision = %v, want %s", r.Package["decision"], wantDecision)
		}
		if r.Package["key_used"] != false {
			t.Fatalf("key_used = %v, want false", r.Package["key_used"])
		}
		if r.Package["receipt_seq"] != wantSeq {
			t.Fatalf("receipt_seq = %v, want %v", r.Package["receipt_seq"], wantSeq)
		}
		if r.Package["boot_id"] == "" || r.Package["boot_id"] == nil {
			t.Fatal("missing boot_id")
		}
	}
	checkReceipt(rec, "hold", 1)

	// Deny on an unknown rule set: still signed and counted.
	if err := v.RegisterStandin(context.Background(), "sbk_live_norule", "acct2", "acct2"); err != nil {
		t.Fatal(err)
	}
	rec = doGated(door, "sbk_live_norule", host, http.MethodPost, "/x", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("deny status = %d", rec.Code)
	}
	checkReceipt(rec, "deny", 1)

	// Unknown stand-in: plain 401, no receipt.
	rec = doGated(door, "sbk_unknown", host, http.MethodPost, "/x", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown status = %d", rec.Code)
	}
	if rec.Header().Get("X-Gate-Receipt") != "" {
		t.Fatal("unknown stand-in must not get a receipt")
	}

	// Second decision for acct1 increments the sequence.
	rec = doGated(door, "sbk_live_dec", host, http.MethodPost, "/v1/refunds", `{"amount":50000}`)
	checkReceipt(rec, "hold", 2)
}
