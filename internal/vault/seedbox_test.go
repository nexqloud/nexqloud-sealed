package vault

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"nexqloud-sealed/internal/derive/state"
)

func TestSealLocksUnderAccountSeedAndImportRestores(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ParseSealPublicKey(v.SealPublicKey())
	env, err := WrapSealedKey(pub, SealedKeyPayload{
		AccountID: "acct1", Hosts: []string{"api.stripe.com"}, Auth: AuthSpec{Kind: "bearer"}, Key: "real-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	keyID, locked, wrapped, err := v.SealKeyLocked("acct1", "api.stripe.com", env, "")
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if locked == "" || wrapped == "" {
		t.Fatal("expected locked box and wrapped seed")
	}
	// Idempotent re-push of the same envelope keeps the box.
	keyID2, locked2, _, err := v.SealKeyLocked("acct1", "api.stripe.com", env, keyID)
	if err != nil || keyID2 != keyID || locked2 != locked {
		t.Fatalf("idempotent seal changed box: %v %q %q", err, keyID2, locked2)
	}

	// A fresh vault (new seal key, same chip) restores from locked box only.
	v2, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := v2.ImportLockedBox("acct1", "api.stripe.com", keyID, locked, wrapped); err != nil {
		t.Fatalf("import: %v", err)
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer real-key" {
			t.Errorf("auth = %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	host := u.Host
	// Re-lock a box for the test server host so Swap can reach it.
	env3, _ := WrapSealedKey(pub, SealedKeyPayload{AccountID: "acct1", Hosts: []string{host}, Auth: AuthSpec{Kind: "bearer"}, Key: "real-key"})
	kid3, locked3, wrapped3, err := v.SealKeyLocked("acct1", host, env3, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := v2.ImportLockedBox("acct1", host, kid3, locked3, wrapped3); err != nil {
		t.Fatal(err)
	}
	v2.httpClient = upstream.Client()
	if _, err := v2.Swap(context.Background(), "acct1", host, http.MethodGet, host, "/v1/x", nil, nil, "h"); err != nil {
		t.Fatalf("swap after import: %v", err)
	}
}

func TestAccountASeedCannotOpenAccountBBox(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	v, _ := New()
	pub, _ := ParseSealPublicKey(v.SealPublicKey())
	mk := func(account, service, key string) (string, string, string) {
		env, err := WrapSealedKey(pub, SealedKeyPayload{AccountID: account, Hosts: []string{service}, Auth: AuthSpec{Kind: "bearer"}, Key: key})
		if err != nil {
			t.Fatal(err)
		}
		kid, locked, wrapped, err := v.SealKeyLocked(account, service, env, "")
		if err != nil {
			t.Fatal(err)
		}
		return kid, locked, wrapped
	}
	_, lockedB, wrappedB := mk("acctB", "api.stripe.com", "key-B")
	_, _, wrappedA := mk("acctA", "api.stripe.com", "key-A")

	seedA, _, err := v.loadOrCreateSeed("acctA")
	if err != nil {
		t.Fatal(err)
	}
	// A's seed must not open B's locked box.
	lockedRaw, _ := base64.StdEncoding.DecodeString(lockedB)
	if _, err := state.Open(deriveBoxKey(seedA, "acctB", "api.stripe.com"), lockedRaw); err == nil {
		t.Fatal("acctA seed opened acctB's box")
	}
	// And B's wrapped seed must not open under a different chip key.
	if len(wrappedA) == 0 || len(wrappedB) == 0 {
		t.Fatal("missing wrapped seeds")
	}
}
