package vault

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestDoorEnforcesRules(t *testing.T) {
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
	env, err := WrapKey(pub, []byte("sk_test_secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.SealKey("acct1", host, env); err != nil {
		t.Fatalf("seal: %v", err)
	}

	rules := []byte(`
rules:
  - service: "*"
    methods: [DELETE]
    decision: deny
  - service: "*"
    methods: [POST]
    path: /v1/refunds
    field: amount
    gt: 100
    decision: hold
  - service: "*"
    decision: allow
`)
	if err := v.SetRule(context.Background(), "acct1", rules); err != nil {
		t.Fatalf("set rule: %v", err)
	}
	if err := v.RegisterStandin(context.Background(), "sbk_live_testkey", "acct1", "acct1"); err != nil {
		t.Fatalf("register standin: %v", err)
	}

	door := NewDoor(v)

	rec := doGated(door, "sbk_live_testkey", host, http.MethodPost, "/v1/refunds", `{"amount":40}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("allow status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Gate-Receipt") == "" {
		t.Fatal("missing receipt header on allow")
	}

	rec = doGated(door, "sbk_live_testkey", host, http.MethodPost, "/v1/refunds", `{"amount":250}`)
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("hold status = %d", rec.Code)
	}
	if decisionOf(rec) != "hold" {
		t.Fatalf("hold decision body = %s", rec.Body.String())
	}

	rec = doGated(door, "sbk_live_testkey", host, http.MethodDelete, "/v1/customers/x", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("deny status = %d", rec.Code)
	}
	if decisionOf(rec) != "deny" {
		t.Fatalf("deny decision body = %s", rec.Body.String())
	}

	rec = doGated(door, "unknown", host, http.MethodGet, "/", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown standin status = %d", rec.Code)
	}
}

func doGated(door *Door, standin, host, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/gate", strings.NewReader(body))
	req.Header.Set("X-API-Key", standin)
	req.Header.Set("X-Gate-Host", host)
	if path != "" {
		req.Header.Set("X-Gate-Path", path)
	}
	rec := httptest.NewRecorder()
	door.ServeHTTP(rec, req)
	return rec
}

func decisionOf(rec *httptest.ResponseRecorder) string {
	var m map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return m["decision"]
}
