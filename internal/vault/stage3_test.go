package vault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"nexqloud-sealed/internal/derive/state"
	"nexqloud-sealed/pkg/verify"
)

func TestReplaceStandinsRetiresOldKey(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	disk := filepath.Join(t.TempDir(), "state.bin")
	bs, s := openSecureDisk(t, disk, wrap)
	if err := s.Put(ctx, keyOwnerKey("key_k1"), []byte("acct1")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, keyOwnerKey("key_k2"), []byte("acct1")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, keyOwnerKey("key_k3"), []byte("acct2")); err != nil {
		t.Fatal(err)
	}
	v := &Vault{store: s}
	if err := v.RegisterStandin(ctx, "sbk_old_1", "acct1", "key_k1", "agent-1"); err != nil {
		t.Fatal(err)
	}
	if err := v.RegisterStandin(ctx, "sbk_old_2", "acct1", "key_k1"); err != nil {
		t.Fatal(err)
	}
	if err := v.RegisterStandin(ctx, "sbk_other_key", "acct1", "key_k2"); err != nil {
		t.Fatal(err)
	}
	if err := v.RegisterStandin(ctx, "sbk_other_acct", "acct2", "key_k3"); err != nil {
		t.Fatal(err)
	}
	if err := v.ReplaceStandins(ctx, "acct1", "key_k1", []StandinKey{
		{Key: "sbk_new_1", AgentID: "agent-1"},
		{Key: "sbk_new_2"},
	}); err != nil {
		t.Fatalf("replace: %v", err)
	}
	check := func(v *Vault) {
		t.Helper()
		for _, k := range []string{"sbk_old_1", "sbk_old_2"} {
			if _, err := v.LookupStandin(ctx, k); !errors.Is(err, ErrStandinRetired) {
				t.Fatalf("lookup %s err = %v, want retired", k, err)
			}
			if err := v.RegisterStandin(ctx, k, "acct1", "key_k1"); !errors.Is(err, ErrStandinRetired) {
				t.Fatalf("register %s err = %v, want retired", k, err)
			}
		}
		for _, k := range []string{"sbk_new_1", "sbk_new_2"} {
			rec, err := v.LookupStandin(ctx, k)
			if err != nil || rec.AccountID != "acct1" || rec.RuleID != "key_k1" {
				t.Fatalf("lookup %s = %+v, %v", k, rec, err)
			}
		}
		for _, k := range []string{"sbk_other_key", "sbk_other_acct"} {
			if _, err := v.LookupStandin(ctx, k); err != nil {
				t.Fatalf("unrelated stand-in %s lost: %v", k, err)
			}
		}
	}
	check(v)
	// Restart.
	bs.Close()
	bs2 := mustBlock(t, disk)
	s2, err := newSecureStore(bs2, wrap)
	if err != nil {
		t.Fatal(err)
	}
	v2 := &Vault{store: s2}
	check(v2)
	// Compaction: keep writing until the store switches halves.
	big := []byte(fmt.Sprintf("%-16384s", "x"))
	for i := 0; i < 2000 && bs2.active == 0; i++ {
		big[0] = byte('a' + i%26)
		if err := s2.Put(ctx, "fill", big); err != nil {
			t.Fatal(err)
		}
	}
	if bs2.active == 0 {
		t.Fatal("compaction never happened")
	}
	check(v2)
	for _, k := range []string{"sbk_old_1", "sbk_old_2"} {
		if _, ok := s2.records[standinStoreKey(standinFingerprint(k))]; ok {
			t.Fatalf("old stand-in %s still in manifest after replace/compaction", k)
		}
	}
}

func TestReplaceStandinsFailedSaveLeavesOldKey(t *testing.T) {
	anchor := newFakeAnchor(t)
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	_, s := openSecureDisk(t, filepath.Join(t.TempDir(), "state.bin"), wrap)
	v := &Vault{store: s}
	if err := v.RegisterStandin(ctx, "sbk_old", "acct1", "key_k1"); err != nil {
		t.Fatal(err)
	}
	anchor.setFail(true)
	if err := v.ReplaceStandins(ctx, "acct1", "key_k1", []StandinKey{{Key: "sbk_new"}}); err == nil {
		t.Fatal("replace during anchor outage must fail")
	}
	if _, err := v.LookupStandin(ctx, "sbk_old"); err != nil {
		t.Fatalf("old key stopped working after failed replace: %v", err)
	}
	if _, err := v.LookupStandin(ctx, "sbk_new"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("new key visible after failed replace: %v", err)
	}
	anchor.setFail(false)
	if err := v.ReplaceStandins(ctx, "acct1", "key_k1", []StandinKey{{Key: "sbk_new"}}); err != nil {
		t.Fatalf("replace after recovery: %v", err)
	}
	if _, err := v.LookupStandin(ctx, "sbk_new"); err != nil {
		t.Fatalf("new key after recover: %v", err)
	}
	if _, err := v.LookupStandin(ctx, "sbk_old"); !errors.Is(err, ErrStandinRetired) {
		t.Fatalf("old key after recover: %v", err)
	}
	// A retry with the same keys is a no-op.
	base := s.base.(*blockStore)
	end := base.end
	if err := v.ReplaceStandins(ctx, "acct1", "key_k1", []StandinKey{{Key: "sbk_new"}}); err != nil {
		t.Fatalf("idempotent retry: %v", err)
	}
	if base.end != end {
		t.Fatalf("idempotent retry appended bytes: %d -> %d", end, base.end)
	}
}

func TestTombstoneSurvivesHandoff(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	oldAtt, oldRel, oldRoots := handoffVerifyAttestation, handoffVerifyRelease, handoffRootsCatalog
	defer func() {
		handoffVerifyAttestation, handoffVerifyRelease, handoffRootsCatalog = oldAtt, oldRel, oldRoots
	}()
	handoffRootsCatalog = func() (map[string]verify.HardwareRoots, error) { return nil, nil }
	handoffVerifyRelease = func(payload, bundle []byte) error { return nil }
	handoffVerifyAttestation = func(attJSON []byte, nonce string, opts verify.VerifyOpts) verify.ReceiptResult {
		return verify.ReceiptResult{OverallOK: true}
	}
	ctx := context.Background()
	A, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := A.RegisterStandin(ctx, "sbk_old", "acct1", "key_k1"); err != nil {
		t.Fatal(err)
	}
	if err := A.ReplaceStandins(ctx, "acct1", "key_k1", []StandinKey{{Key: "sbk_new"}}); err != nil {
		t.Fatal(err)
	}
	// Simulate a stale stand-in record still present on the old side while the
	// new side already tombstoned that key.
	if err := A.store.Put(ctx, standinStoreKey(standinFingerprint("sbk_stale")), []byte(`{"account_id":"acct1","rule_id":"key_k1"}`)); err != nil {
		t.Fatal(err)
	}
	B, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := B.store.Put(ctx, forgottenStandinKey(standinFingerprint("sbk_stale")), []byte("1")); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/handoff/challenge", func(w http.ResponseWriter, r *http.Request) {
		n, _ := A.IssueHandoffChallenge()
		_ = json.NewEncoder(w).Encode(map[string]string{"nonce": n})
	})
	mux.HandleFunc("/v1/handoff/claim", func(w http.ResponseWriter, r *http.Request) {
		var req HandoffRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		resp, err := A.PrepareHandoff(req)
		if err != nil {
			http.Error(w, err.Error(), 403)
			return
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	if err := B.PullHandoff(ctx, srv.URL, "tok", "measurement=deadbeef\nrelease=1\n", []byte(`{}`)); err != nil {
		t.Fatalf("pull handoff: %v", err)
	}
	if _, err := B.LookupStandin(ctx, "sbk_new"); err != nil {
		t.Fatalf("new stand-in missing after handoff: %v", err)
	}
	for _, k := range []string{"sbk_old", "sbk_stale"} {
		if _, err := B.LookupStandin(ctx, k); !errors.Is(err, ErrStandinRetired) {
			t.Fatalf("handoff revived %s: %v", k, err)
		}
		if err := B.RegisterStandin(ctx, k, "acct1", "key_k1"); !errors.Is(err, ErrStandinRetired) {
			t.Fatalf("register %s after handoff err = %v", k, err)
		}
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

func TestDiskErrorRefusesLaterSaves(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	disk := filepath.Join(t.TempDir(), "state.bin")
	bs, s := openSecureDisk(t, disk, wrap)
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	bs.f.Close()
	if err := s.Put(ctx, "a", []byte("two")); err == nil {
		t.Fatal("write on a failed disk must error")
	}
	err := s.Put(ctx, "b", []byte("bee"))
	if err == nil || !strings.Contains(err.Error(), "restart required") {
		t.Fatalf("later save err = %v, want restart required", err)
	}
	if v, err := s.Get(ctx, "a"); err != nil || string(v) != "one" {
		t.Fatalf("read after disk error = %q, %v", v, err)
	}
	if _, _, _, failed, ok := s.diskUsage(); !ok || !failed {
		t.Fatalf("diskUsage failed = %v ok = %v", failed, ok)
	}
	bs2 := mustBlock(t, disk)
	defer bs2.Close()
	s2, err := newSecureStore(bs2, wrap)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s2.Get(ctx, "a"); err != nil || string(v) != "one" {
		t.Fatalf("disk state after error = %q, %v", v, err)
	}
}
