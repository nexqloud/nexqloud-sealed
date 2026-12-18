package vault

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type upstreamLog struct {
	mu   sync.Mutex
	auth []string
}

func (u *upstreamLog) add(a string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.auth = append(u.auth, a)
}

func (u *upstreamLog) calls() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.auth...)
}

func newLoggingUpstream(t *testing.T) (*httptest.Server, *upstreamLog, string) {
	t.Helper()
	log := &upstreamLog{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return srv, log, u.Host
}

func sealNamedSecret(t *testing.T, v *Vault, account, host, name, key string) string {
	t.Helper()
	pub, err := ParseSealPublicKey(v.SealPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	env, err := WrapSealedKey(pub, SealedKeyPayload{
		AccountID: account, ServiceName: name, Hosts: []string{host}, Auth: AuthSpec{Kind: "bearer"}, Key: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := v.SealKey(account, host, env)
	if err != nil {
		t.Fatalf("seal %s: %v", name, err)
	}
	if err := v.SetRule(context.Background(), keyID, []byte("rules:\n  - service: \"*\"\n    decision: allow\n")); err != nil {
		t.Fatalf("rule %s: %v", name, err)
	}
	return keyID
}

func gatedCall(door *Door, key, service, host, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/gate", strings.NewReader(body))
	req.Header.Set("X-API-Key", key)
	if service != "" {
		req.Header.Set("X-Gate-Service", service)
	}
	if host != "" {
		req.Header.Set("X-Gate-Host", host)
	}
	if path != "" {
		req.Header.Set("X-Gate-Path", path)
	}
	rec := httptest.NewRecorder()
	door.ServeHTTP(rec, req)
	return rec
}

func receiptPackage(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	raw := rec.Header().Get("X-Gate-Receipt")
	if raw == "" {
		t.Fatal("missing X-Gate-Receipt")
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	var r SwapReceipt
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if !VerifySwapReceipt(r) {
		t.Fatal("receipt signature does not verify")
	}
	return r.Package
}

func TestRevokedExpiredAndUnknownServiceAreRefused(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	upstream, log, host := newLoggingUpstream(t)

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	v.httpClient = upstream.Client()

	sealNamedSecret(t, v, "acct1", host, "stripe", "sk_live_stripe")
	tempID := sealNamedSecret(t, v, "acct1", host, "temporary", "sk_live_temp")
	door := NewDoor(v)
	ctx := context.Background()

	gateKey := "sbg_live_revoked"
	hash := gateKeyHash(gateKey)
	until := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	if err := v.ReplaceGateKeys(ctx, "acct1", "bot-1", []GateKeyInput{{Hash: hash, ValidUntil: until}}); err != nil {
		t.Fatalf("register gate key: %v", err)
	}
	if rec := gatedCall(door, gateKey, "stripe", "", http.MethodGet, "/v1/charges", ""); rec.Code != http.StatusOK {
		t.Fatalf("stripe call status = %d, body=%s", rec.Code, rec.Body.String())
	}

	if err := v.DeleteKey(ctx, "other-account", tempID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete with the wrong account: err = %v, want ErrNotFound", err)
	}
	if err := v.DeleteKey(ctx, "acct1", tempID); err != nil {
		t.Fatalf("delete key: %v", err)
	}
	for _, name := range []string{"temporary", "missing"} {
		rec := gatedCall(door, gateKey, name, "", http.MethodGet, "/v1/charges", "")
		if rec.Code != http.StatusForbidden || decisionOf(rec) != string(DecisionDeny) {
			t.Fatalf("service %q status = %d body=%s, want 403 deny", name, rec.Code, rec.Body.String())
		}
		if receiptPackage(t, rec)["decision"] != string(DecisionDeny) {
			t.Fatalf("service %q receipt is not a deny", name)
		}
	}

	past := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	if err := v.ReplaceGateKeys(ctx, "acct1", "bot-1", []GateKeyInput{{Hash: hash, ValidUntil: past}}); err != nil {
		t.Fatalf("shorten expiry: %v", err)
	}
	if rec := gatedCall(door, gateKey, "stripe", "", http.MethodGet, "/v1/charges", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired gate key status = %d, want 401", rec.Code)
	}
	if err := v.ReplaceGateKeys(ctx, "acct1", "bot-1", []GateKeyInput{{Hash: hash, ValidUntil: until}}); err == nil {
		t.Fatal("extending a stored valid_until must be refused")
	}

	current := "sbg_live_current"
	currentHash := gateKeyHash(current)
	if err := v.ReplaceGateKeys(ctx, "acct1", "bot-1", []GateKeyInput{{Hash: currentHash}}); err != nil {
		t.Fatalf("replace with current key: %v", err)
	}
	if rec := gatedCall(door, current, "stripe", "", http.MethodGet, "/v1/charges", ""); rec.Code != http.StatusOK {
		t.Fatalf("current key status = %d, body=%s", rec.Code, rec.Body.String())
	}

	if err := v.ReplaceGateKeys(ctx, "acct1", "bot-1", nil); err != nil {
		t.Fatalf("revoke all: %v", err)
	}
	if rec := gatedCall(door, current, "stripe", "", http.MethodGet, "/v1/charges", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key status = %d, want 401", rec.Code)
	}
	if err := v.ReplaceGateKeys(ctx, "acct1", "bot-1", []GateKeyInput{{Hash: currentHash}}); !errors.Is(err, ErrGateKeyRetired) {
		t.Fatalf("pushing a revoked hash again: err = %v, want ErrGateKeyRetired", err)
	}
	if rec := gatedCall(door, current, "stripe", "", http.MethodGet, "/v1/charges", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("re-pushed revoked key status = %d, want 401", rec.Code)
	}
	if got := len(log.calls()); got != 2 {
		t.Fatalf("upstream hits = %d, want 2 (the two allowed calls)", got)
	}
}

func TestGateKeyRoutesEachServiceToItsSealedHost(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	_, stripeLog, stripeHost := newLoggingUpstream(t)
	_, openaiLog, openaiHost := newLoggingUpstream(t)

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	v.httpClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	stripeID := sealNamedSecret(t, v, "acct1", stripeHost, "stripe", "sk_live_stripe_a")
	stripeSecondID := sealNamedSecret(t, v, "acct1", stripeHost, "stripe_second", "sk_live_stripe_b")
	openaiID := sealNamedSecret(t, v, "acct1", openaiHost, "openai", "sk_live_openai")

	gateKey := "sbg_live_route"
	if err := v.ReplaceGateKeys(context.Background(), "acct1", "bot-1", []GateKeyInput{{Hash: gateKeyHash(gateKey)}}); err != nil {
		t.Fatalf("register gate key: %v", err)
	}
	door := NewDoor(v)

	rec := gatedCall(door, gateKey, "stripe", "", http.MethodGet, "/v1/charges", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("stripe status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if pkg := receiptPackage(t, rec); pkg["agent_id"] != "bot-1" || pkg["key_id"] != stripeID {
		t.Fatalf("stripe receipt = %v, want agent bot-1 and key %s", pkg, stripeID)
	}
	if got := stripeLog.calls(); len(got) != 1 || got[0] != "Bearer sk_live_stripe_a" {
		t.Fatalf("stripe calls = %v", got)
	}

	rec = gatedCall(door, gateKey, "stripe_second", "", http.MethodGet, "/v1/charges", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("second stripe status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if pkg := receiptPackage(t, rec); pkg["key_id"] != stripeSecondID {
		t.Fatalf("second stripe receipt key_id = %v, want %s", pkg["key_id"], stripeSecondID)
	}
	if got := stripeLog.calls(); len(got) != 2 || got[1] != "Bearer sk_live_stripe_b" {
		t.Fatalf("stripe calls = %v", got)
	}

	rec = gatedCall(door, gateKey, "openai", "", http.MethodGet, "/v1/models", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("openai status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if pkg := receiptPackage(t, rec); pkg["key_id"] != openaiID {
		t.Fatalf("openai receipt key_id = %v, want %s", pkg["key_id"], openaiID)
	}
	if got := openaiLog.calls(); len(got) != 1 || got[0] != "Bearer sk_live_openai" {
		t.Fatalf("openai calls = %v", got)
	}
	if got := len(stripeLog.calls()); got != 2 {
		t.Fatalf("stripe hits after openai call = %d, want 2", got)
	}

	if err := v.RegisterStandin(context.Background(), "sbk_live_stripe", "acct1", stripeID, "bot-1"); err != nil {
		t.Fatalf("register stand-in: %v", err)
	}
	rec = gatedCall(door, "sbk_live_stripe", "stripe", "", http.MethodGet, "/v1/charges", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("stand-in own service status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if got := stripeLog.calls(); len(got) != 3 || got[2] != "Bearer sk_live_stripe_a" {
		t.Fatalf("stripe calls = %v", got)
	}
	rec = gatedCall(door, "sbk_live_stripe", "openai", "", http.MethodGet, "/v1/models", "")
	if rec.Code != http.StatusForbidden || decisionOf(rec) != string(DecisionDeny) {
		t.Fatalf("stand-in other service status = %d body=%s, want 403 deny", rec.Code, rec.Body.String())
	}
	if receiptPackage(t, rec)["agent_id"] != "bot-1" {
		t.Fatal("stand-in deny receipt does not name the agent")
	}
	if got := len(openaiLog.calls()); got != 1 {
		t.Fatalf("openai hits after refused stand-in = %d, want 1", got)
	}
	if got := len(stripeLog.calls()); got != 3 {
		t.Fatalf("stripe hits after refused stand-in = %d, want 3", got)
	}
}
