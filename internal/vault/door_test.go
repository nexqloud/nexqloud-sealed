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
	env := wrapTestKey(t, pub, "acct1", []string{host}, "sk_test_secret")

	keyID, err := v.SealKey("acct1", host, env)
	if err != nil {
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
	if err := v.SetRule(context.Background(), keyID, rules); err != nil {
		t.Fatalf("set rule: %v", err)
	}
	if err := v.RegisterStandin(context.Background(), "sbk_live_testkey", "acct1", keyID); err != nil {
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

func TestOutsideCallReachesOnlySealedHost(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")

	var sealedHits, otherHits int
	sealed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sealedHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer sealed.Close()
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()

	sealedURL, err := url.Parse(sealed.URL)
	if err != nil {
		t.Fatal(err)
	}
	otherURL, err := url.Parse(other.URL)
	if err != nil {
		t.Fatal(err)
	}
	sealedHost, otherHost := sealedURL.Host, otherURL.Host

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	v.httpClient = sealed.Client()
	pub, err := ParseSealPublicKey(v.SealPublicKey())
	if err != nil {
		t.Fatal(err)
	}

	seal := func(host string) string {
		env, err := WrapSealedKey(pub, SealedKeyPayload{
			AccountID: "acct1", Hosts: []string{host}, Auth: AuthSpec{Kind: "bearer"}, Key: "k",
		})
		if err != nil {
			t.Fatal(err)
		}
		keyID, err := v.SealKey("acct1", host, env)
		if err != nil {
			t.Fatal(err)
		}
		return keyID
	}
	keyID := seal(sealedHost)
	seal(otherHost)
	if err := v.SetRule(context.Background(), keyID, []byte("rules:\n  - service: \"*\"\n    decision: allow\n")); err != nil {
		t.Fatal(err)
	}
	if err := v.RegisterStandin(context.Background(), "sbk_live_outside", "acct1", keyID); err != nil {
		t.Fatal(err)
	}
	door := NewDoor(v)

	req := httptest.NewRequest(http.MethodPost, "/gate", strings.NewReader(`{}`))
	req.Header.Set("X-API-Key", "sbk_live_outside")
	req.Header.Set("X-Gate-Path", "/v1/charges")
	rec := httptest.NewRecorder()
	door.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("outside call status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if sealedHits != 1 || otherHits != 0 {
		t.Fatalf("hits sealed=%d other=%d, want 1 and 0", sealedHits, otherHits)
	}
	if rec.Header().Get("X-Gate-Receipt") == "" {
		t.Fatal("missing receipt header on outside call")
	}

	rec = doGated(door, "sbk_live_outside", otherHost, http.MethodGet, "/", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("other host status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if otherHits != 0 {
		t.Fatalf("other host reached %d times", otherHits)
	}

	rec = doGated(door, "sbk_live_outside", sealedHost, http.MethodGet, "/", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("sealed host with header status = %d, body=%s", rec.Code, rec.Body.String())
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
	var body struct {
		Error struct {
			Decision string `json:"decision"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Error.Decision
}
