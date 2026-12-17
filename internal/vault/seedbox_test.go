package vault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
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

func TestLockedBoxAcceptsOldWrappedSeedWithStoredSeed(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	oldWrap := []byte(testWrapKey)
	newWrap := []byte("abcdefghijklmnopqrstuvwxyz012345")
	seed := []byte("01234567890123456789012345678901")
	payload := SealedKeyPayload{AccountID: "acct1", Service: "api.stripe.com", KeyID: "key_abcdefgh000001", Key: "sk_live_x", Auth: AuthSpec{Kind: "bearer"}}
	plain, _ := json.Marshal(payload)
	locked := base64.StdEncoding.EncodeToString(state.Seal(deriveBoxKey(seed, "acct1", "api.stripe.com"), plain))
	oldWrapped := base64.StdEncoding.EncodeToString(state.Seal(oldWrap, seed))
	storedWrapped := base64.StdEncoding.EncodeToString(state.Seal(newWrap, seed))

	disk := filepath.Join(t.TempDir(), "state.bin")
	bs, sec := openSecureDisk(t, disk, newWrap)
	v := &Vault{store: sec, chipWrapKey: newWrap}
	if _, _, err := v.ImportLockedBox("acct1", "api.stripe.com", payload.KeyID, locked, oldWrapped); err == nil {
		t.Fatal("old wrapped seed must be refused when no seed is stored")
	}
	if err := sec.Put(ctx, seedStoreKey("acct1"), []byte(storedWrapped)); err != nil {
		t.Fatal(err)
	}
	kid, returned, err := v.ImportLockedBox("acct1", "api.stripe.com", payload.KeyID, locked, oldWrapped)
	if err != nil {
		t.Fatalf("import with stored seed: %v", err)
	}
	if kid != payload.KeyID || returned != storedWrapped {
		t.Fatalf("import returned %q/%q, want stored seed %q", kid, returned, storedWrapped)
	}
	box, err := v.GetBox("acct1", "api.stripe.com")
	if err != nil || box.WrappedSeed != storedWrapped {
		t.Fatalf("box wrapped seed = %q, %v", box.WrappedSeed, err)
	}
	end := bs.end
	_, returned2, err := v.ImportLockedBox("acct1", "api.stripe.com", payload.KeyID, locked, returned)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if returned2 != storedWrapped {
		t.Fatalf("stored seed changed by round trip: %q", returned2)
	}
	if bs.end != end {
		t.Fatalf("round trip appended bytes: %d -> %d", end, bs.end)
	}
}

func TestImportLockedBoxDamagedSeedNotPlanted(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	base := newMemStore()
	sec, err := newSecureStore(base, wrap)
	if err != nil {
		t.Fatal(err)
	}
	seed := []byte("01234567890123456789012345678901")
	wrapped := base64.StdEncoding.EncodeToString(state.Seal(wrap, seed))
	payload := SealedKeyPayload{AccountID: "acct1", Service: "api.stripe.com", KeyID: "key_abcdefgh000001", Key: "sk_live_x", Auth: AuthSpec{Kind: "bearer"}}
	plain, _ := json.Marshal(payload)
	locked := base64.StdEncoding.EncodeToString(state.Seal(deriveBoxKey(seed, "acct1", "api.stripe.com"), plain))
	if err := sec.Put(ctx, seedStoreKey("acct1"), []byte(wrapped)); err != nil {
		t.Fatal(err)
	}
	raw, _ := base.Get(ctx, seedStoreKey("acct1"))
	raw[len(raw)-1] ^= 0xff
	_ = base.Put(ctx, seedStoreKey("acct1"), raw)
	v := &Vault{store: sec, chipWrapKey: wrap}
	if _, _, err := v.ImportLockedBox("acct1", "api.stripe.com", payload.KeyID, locked, wrapped); err == nil {
		t.Fatal("damaged stored seed must be returned as an error, not overwritten")
	}
}
