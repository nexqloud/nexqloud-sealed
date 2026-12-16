package vault

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"nexqloud-sealed/pkg/verify"
)

func testEnvelope(t *testing.T, v *Vault, account, service, key string, extra func(*SealedKeyPayload)) []byte {
	t.Helper()
	pub, err := ParseSealPublicKey(v.SealPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	p := SealedKeyPayload{AccountID: account, Hosts: []string{service}, Auth: AuthSpec{Kind: "bearer"}, Key: key}
	if extra != nil {
		extra(&p)
	}
	env, err := WrapSealedKey(pub, p)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestBoxIdentityImportRefused(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	a, err := New()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ParseSealPublicKey(a.SealPublicKey())
	env, _ := WrapSealedKey(pub, SealedKeyPayload{AccountID: "acct1", Hosts: []string{"api.stripe.com"}, Auth: AuthSpec{Kind: "bearer"}, Key: "sk_live"})
	keyID, locked, wrapped, err := a.SealKeyLocked("acct1", "api.stripe.com", env, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := New()
	if _, err := b.ImportLockedBox("acct1", "api.stripe.com", "key_github0000000000000000", locked, wrapped); err == nil {
		t.Fatal("Stripe box imported under another key id must be refused")
	}
	if _, err := b.ImportLockedBox("acct1", "api.github.com", keyID, locked, wrapped); err == nil {
		t.Fatal("Stripe box imported under another service must be refused")
	}
	if _, err := b.ImportLockedBox("acct1", "api.stripe.com", keyID, locked, wrapped); err != nil {
		t.Fatalf("valid import: %v", err)
	}
	owner, err := b.KeyOwner(keyID)
	if err != nil || owner != "acct1" {
		t.Fatalf("owner after import = %q, %v", owner, err)
	}
}

func TestDoorStandinCannotDriveAnotherKeysBox(t *testing.T) {
	v := NewTestVault(t)
	pub, _ := ParseSealPublicKey(v.SealPublicKey())
	stripeEnv, _ := WrapSealedKey(pub, SealedKeyPayload{AccountID: "acct1", Hosts: []string{"api.stripe.com"}, Auth: AuthSpec{Kind: "bearer"}, Key: "sk_test"})
	ghEnv, _ := WrapSealedKey(pub, SealedKeyPayload{AccountID: "acct1", Hosts: []string{"api.github.com"}, Auth: AuthSpec{Kind: "bearer"}, Key: "gh_test"})
	stripeID, _, _, err := v.SealKeyLocked("acct1", "api.stripe.com", stripeEnv, "")
	if err != nil {
		t.Fatal(err)
	}
	ghID, _, _, err := v.SealKeyLocked("acct1", "api.github.com", ghEnv, "")
	if err != nil {
		t.Fatal(err)
	}
	_ = stripeID
	if err := v.SetRule(context.Background(), ghID, []byte("rules:\n  - service: \"*\"\n    decision: allow\n")); err != nil {
		t.Fatal(err)
	}
	if err := v.SetRule(context.Background(), stripeID, []byte("rules:\n  - service: \"*\"\n    decision: deny\n")); err != nil {
		t.Fatal(err)
	}
	if err := v.RegisterStandin(context.Background(), "sbk_github", "acct1", ghID); err != nil {
		t.Fatal(err)
	}
	door := NewDoor(v)
	rec := doGated(door, "sbk_github", "api.stripe.com", http.MethodGet, "/v1/balance", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-key stand-in status = %d, want 403", rec.Code)
	}
}

func NewTestVault(t *testing.T) *Vault {
	t.Helper()
	t.Setenv("NEXQLOUD_DEV", "1")
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func testSignDigest(t *testing.T, p *testPasskey, digest []byte) []byte {
	t.Helper()
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, digest)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func assertWithCount(t *testing.T, p *testPasskey, challenge []byte, count uint32) Assertion {
	t.Helper()
	rpHash := sha256.Sum256([]byte(testPasskeyRPID))
	auth := make([]byte, 0, 37)
	auth = append(auth, rpHash[:]...)
	auth = append(auth, 0x05)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], count)
	auth = append(auth, cnt[:]...)
	cd, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin":    testPasskeyOrigin,
	})
	sum := sha256.Sum256(cd)
	signed := append(append([]byte{}, auth...), sum[:]...)
	digest := sha256.Sum256(signed)
	sig := testSignDigest(t, p, digest[:])
	return Assertion{
		CredentialID:      p.credID,
		AuthenticatorData: base64.StdEncoding.EncodeToString(auth),
		ClientDataJSON:    base64.StdEncoding.EncodeToString(cd),
		Signature:         base64.StdEncoding.EncodeToString(sig),
	}
}

func TestUnblockReplayRefusedWithZeroSignCount(t *testing.T) {
	v, p1, _, _ := setupPasskeyAccount(t)
	ch, _ := agentBlockedChallenge("acct1", "agent-1", false)
	a := assertWithCount(t, p1, ch, 0)
	if err := v.VerifyAgentBlocked("acct1", "agent-1", false, a); err != nil {
		t.Fatalf("first unblock: %v", err)
	}
	if err := v.VerifyAgentBlocked("acct1", "agent-1", false, a); err == nil {
		t.Fatal("replayed unblock assertion must be refused with sign count 0")
	}
}

func TestStateTamperMissingAndCopyFailClosed(t *testing.T) {
	v, _, _, keyID := setupPasskeyAccount(t)
	sec, ok := v.store.(*secureStore)
	if !ok {
		t.Fatal("expected secure store")
	}
	base, ok := sec.base.(*memStore)
	if !ok {
		t.Fatal("expected mem base")
	}
	// Tamper the passkey record.
	pkKey := passkeyStoreKey("acct1")
	raw, err := base.Get(context.Background(), pkKey)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := base.Put(context.Background(), pkKey, raw); err != nil {
		t.Fatal(err)
	}
	if !v.HasPasskeys("acct1") {
		t.Fatal("damaged passkey record must fail closed (enforcement stays on)")
	}
	if err := v.SetSignedRule(context.Background(), "acct1", keyID, "rules:\n  - service: \"*\"\n    decision: allow\n", 1, Assertion{}); err == nil {
		t.Fatal("rule change must fail closed while passkey state is damaged")
	}
	// Missing passkey record.
	delete(base.m, pkKey)
	v2, p1, _, _ := setupPasskeyAccount(t)
	sec2 := v2.store.(*secureStore)
	sec2.base.(*memStore).m = map[string][]byte{}
	// keep manifest, delete only passkey record
	rawManifest, _ := sec2.base.Get(context.Background(), manifestStoreKey)
	sec2.base.(*memStore).m[manifestStoreKey] = rawManifest
	if !v2.HasPasskeys("acct1") {
		t.Fatal("deleted passkey record must fail closed")
	}
	ch, _ := agentBlockedChallenge("acct1", "a1", false)
	if err := v2.VerifyAgentBlocked("acct1", "a1", false, assertWithCount(t, p1, ch, 0)); err == nil {
		t.Fatal("assertion verification must fail when passkey record is missing")
	}
	// Copy a record under another name: AAD rejects.
	v3, _, _, keyID3 := setupPasskeyAccount(t)
	sec3 := v3.store.(*secureStore)
	rulesRaw, _ := sec3.base.Get(context.Background(), rulesStoreKey(keyID3))
	if err := sec3.base.Put(context.Background(), "rulever:other", rulesRaw); err != nil {
		t.Fatal(err)
	}
	sec3.records["rulever:other"] = recordMeta{Seq: 1, Hash: ""}
	if _, err := sec3.Get(context.Background(), "rulever:other"); err == nil {
		t.Fatal("record copied to another name must be rejected")
	}
	// Tamper a plaintext rule record.
	v4, _, _, keyID4 := setupPasskeyAccount(t)
	sec4 := v4.store.(*secureStore)
	rr, _ := sec4.base.Get(context.Background(), rulesStoreKey(keyID4))
	rr[len(rr)-1] ^= 0xff
	_ = sec4.base.Put(context.Background(), rulesStoreKey(keyID4), rr)
	if _, err := v4.GetRule(context.Background(), keyID4); err == nil {
		t.Fatal("tampered rule record must be rejected")
	}
}

func TestBootAnchorRejectsRollbackAndUnreachable(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	var mu sync.Mutex
	var head []byte
	anchor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPut {
			b := make([]byte, 0)
			buf := make([]byte, 4096)
			for {
				n, err := r.Body.Read(buf)
				b = append(b, buf[:n]...)
				if err != nil {
					break
				}
			}
			head = b
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if head == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(head)
	}))
	defer anchor.Close()
	dir := t.TempDir()
	t.Setenv("NEXQLOUD_VAULT_STORE_DIR", dir)
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.URL)

	v1, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := v1.store.Put(context.Background(), "test:one", []byte("one")); err != nil {
		t.Fatal(err)
	}
	snap := t.TempDir()
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		_ = os.WriteFile(filepath.Join(snap, e.Name()), b, 0o600)
	}
	// Advance state and anchor.
	if err := v1.store.Put(context.Background(), "test:two", []byte("two")); err != nil {
		t.Fatal(err)
	}
	// Roll the disk back to the old snapshot while the anchor has the newer head.
	entries, _ = os.ReadDir(snap)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(snap, e.Name()))
		_ = os.WriteFile(filepath.Join(dir, e.Name()), b, 0o600)
	}
	if _, err := New(); err == nil {
		t.Fatal("rolled-back disk must be refused at boot")
	}
	// Anchor unreachable at boot also refuses.
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "http://127.0.0.1:1/nope")
	if _, err := New(); err == nil {
		t.Fatal("unreachable anchor at boot must refuse")
	}
}


func TestPauseAndResumeWithPasskeys(t *testing.T) {
	v, p1, _, keyID := setupPasskeyAccount(t)
	if err := v.SetPausedRule(context.Background(), keyID, []byte("rules:\n  - service: \"*\"\n    decision: deny\n")); err != nil {
		t.Fatalf("pause: %v", err)
	}
	// Resume with the old preview (same version) is refused.
	if err := v.SetSignedRule(context.Background(), "acct1", keyID, "rules:\n  - service: \"*\"\n    decision: allow\n", 0, Assertion{}); err == nil {
		t.Fatal("resume without a new signed version must be refused")
	}
	ch, _ := ruleChallenge("acct1", keyID, "rules:\n  - service: \"*\"\n    decision: allow\n", 1)
	if err := v.SetSignedRule(context.Background(), "acct1", keyID, "rules:\n  - service: \"*\"\n    decision: allow\n", 1, p1.assert(t, ch)); err != nil {
		t.Fatalf("resume with fresh passkey: %v", err)
	}
}

func TestStrictEnvelopeRequiresPasskeyRulesAndApproval(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	t.Setenv("NEXQLOUD_PASSKEY_ORIGINS", testPasskeyOrigin)
	t.Setenv("NEXQLOUD_PASSKEY_RPID", testPasskeyRPID)
	v, _ := New()
	v.strictEnvelope = true
	// No passkey and no rules on a fresh account is refused.
	env := testEnvelope(t, v, "acct1", "api.stripe.com", "k", func(p *SealedKeyPayload) {
		p.Rules = "rules:\n  - service: \"*\"\n    decision: allow\n"
	})
	if _, _, _, err := v.SealKeyLocked("acct1", "api.stripe.com", env, ""); err == nil {
		t.Fatal("production must refuse a key for an account with no passkey")
	}
	// First key sets up passkey + recovery + rules.
	pk1 := newTestPasskey(t, "laptop")
	// create a second vault for a clean account
	v2, _ := New()
	v2.strictEnvelope = true
	rec := strings.Repeat("a", 64)
	env = testEnvelope(t, v2, "acct1", "api.stripe.com", "k1", func(p *SealedKeyPayload) {
		p.Passkeys = []Passkey{pk1.pk}
		p.RecoveryHash = rec
		p.Rules = "rules:\n  - service: \"*\"\n    decision: deny\n"
	})
	if _, _, _, err := v2.SealKeyLocked("acct1", "api.stripe.com", env, ""); err != nil {
		t.Fatalf("first key: %v", err)
	}
	// A second key without approval is refused.
	env2 := testEnvelope(t, v2, "acct1", "api.github.com", "gh", func(p *SealedKeyPayload) {
		p.Rules = "rules:\n  - service: \"*\"\n    decision: allow\n"
	})
	if _, _, _, err := v2.SealKeyLocked("acct1", "api.github.com", env2, ""); err == nil {
		t.Fatal("new key on passkey account without approval must be refused")
	}
	// With a passkey approval covering key id, hosts and first rules it succeeds.
	newID := "key_0123456789abcdef01234567"
	rules := "rules:\n  - service: \"*\"\n    decision: allow\n"
	ch, _ := newKeyChallenge("acct1", newID, "api.github.com", []string{"api.github.com"}, rules)
	approval := pk1.assert(t, ch)
	env3 := testEnvelope(t, v2, "acct1", "api.github.com", "gh", func(p *SealedKeyPayload) {
		p.KeyID = newID
		p.Rules = rules
		p.KeyApproval = &approval
	})
	gotID, _, _, err := v2.SealKeyLocked("acct1", "api.github.com", env3, "")
	if err != nil || gotID != newID {
		t.Fatalf("approved new key: id=%s err=%v", gotID, err)
	}
}

func TestStateAnchorCheckNoRollbackBadHead(t *testing.T) {
	// A forged/old head with an invalid signature must be refused.
	t.Setenv("NEXQLOUD_DEV", "1")
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"seq":1,"root":"x","signature":"00"}`))
	}))
	defer bad.Close()
	t.Setenv("NEXQLOUD_VAULT_STORE_DIR", t.TempDir())
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", bad.URL)
	if _, err := New(); err == nil {
		t.Fatal("invalid anchor head must refuse boot")
	}
}

var _ = errors.Is


func mockHandoffVerify(t *testing.T) {
	t.Helper()
	oldAtt, oldRel, oldRoots := handoffVerifyAttestation, handoffVerifyRelease, handoffRootsCatalog
	t.Cleanup(func() {
		handoffVerifyAttestation, handoffVerifyRelease, handoffRootsCatalog = oldAtt, oldRel, oldRoots
	})
	handoffRootsCatalog = func() (map[string]verify.HardwareRoots, error) { return nil, nil }
	handoffVerifyRelease = func(payload, bundle []byte) error { return nil }
	handoffVerifyAttestation = func(attJSON []byte, nonce string, opts verify.VerifyOpts) verify.ReceiptResult {
		return verify.ReceiptResult{OverallOK: true}
	}
}

func TestHandoffFullStateBetweenNewVaultsAndFreeze(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	t.Setenv("NEXQLOUD_PASSKEY_ORIGINS", testPasskeyOrigin)
	t.Setenv("NEXQLOUD_PASSKEY_RPID", testPasskeyRPID)
	mockHandoffVerify(t)
	A, _ := New()
	if _, err := A.EnsureChipSecrets([]string{"vault"}); err != nil {
		t.Fatal(err)
	}
	pk1 := newTestPasskey(t, "laptop")
	rules := "rules:\n  - service: \"*\"\n    decision: hold\n"
	pub, _ := ParseSealPublicKey(A.SealPublicKey())
	rec := strings.Repeat("a", 64)
	env, _ := WrapSealedKey(pub, SealedKeyPayload{
		AccountID: "acct1", Hosts: []string{"api.stripe.com"}, Auth: AuthSpec{Kind: "bearer"}, Key: "real",
		Passkeys: []Passkey{pk1.pk}, RecoveryHash: rec, Rules: rules,
	})
	keyID, _, _, err := A.SealKeyLocked("acct1", "api.stripe.com", env, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := A.RegisterStandin(context.Background(), "sbk_live", "acct1", keyID); err != nil {
		t.Fatal(err)
	}
	if err := A.SetAgentBlocked(context.Background(), "acct1", "agent-1", true); err != nil {
		t.Fatal(err)
	}
	door := NewDoor(A)
	hr := doGated(door, "sbk_live", "api.stripe.com", http.MethodPost, "/v1/refunds", `{"amount":1}`)
	if hr.Code != http.StatusPreconditionRequired {
		t.Fatalf("hold call status = %d, want 428", hr.Code)
	}
	approvals, _ := A.ListApprovals(context.Background(), "acct1")
	if len(approvals) == 0 {
		t.Fatal("expected a pending approval before handoff")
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
	B, _ := New()
	if err := B.PullHandoff(context.Background(), srv.URL, "tok", "measurement=deadbeef\nrelease=1\n", []byte(`{}`)); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if !A.Frozen() {
		t.Fatal("old vault must be frozen after handoff")
	}
	if err := A.store.Put(context.Background(), "x", []byte("y")); err == nil {
		t.Fatal("frozen old vault must refuse writes")
	}
	A.Unfreeze()
	if A.Frozen() {
		t.Fatal("unfreeze failed")
	}
	// New vault has owners, rules, passkeys, blocked agents, approvals, stand-ins.
	if owner, err := B.KeyOwner(keyID); err != nil || owner != "acct1" {
		t.Fatalf("B owner = %q, %v", owner, err)
	}
	if r, err := B.GetRule(context.Background(), keyID); err != nil || !strings.Contains(string(r), "hold") {
		t.Fatalf("B rule = %q, %v", r, err)
	}
	if !B.HasPasskeys("acct1") || !B.AgentBlocked(context.Background(), "acct1", "agent-1") {
		t.Fatal("B lost passkeys or agent block")
	}
	aps, _ := B.ListApprovals(context.Background(), "acct1")
	if len(aps) == 0 {
		t.Fatal("B lost pending approvals")
	}
	// Recovery code still works on B after handoff.
	fresh := newTestPasskey(t, "new")
	if err := B.ResetPasskeysWithRecovery("acct1", []Passkey{fresh.pk}, rec, strings.Repeat("b", 64)); err != nil {
		t.Fatalf("recovery after handoff: %v", err)
	}
}

func TestHandoffReleaseComparison(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	mockHandoffVerify(t)
	prev := SetBuildReleaseForTest(5)
	defer SetBuildReleaseForTest(prev)
	A, _ := New()
	att := json.RawMessage(`{"seal_pubkey":"` + A.SealPublicKey() + `"}`)
	try := func(manifest string) error {
		nonce, _ := A.IssueHandoffChallenge()
		_, err := A.PrepareHandoff(HandoffRequest{
			Nonce: nonce, Attestation: att, ReleaseManifest: manifest, ReleaseBundle: json.RawMessage(`{}`),
		})
		return err
	}
	if err := try("measurement=dev\nrelease=4\n"); err == nil {
		t.Fatal("lower release must be refused")
	}
	if err := try("measurement=other\nrelease=5\n"); err == nil {
		t.Fatal("same release with a different measurement must be refused")
	}
	if err := try("measurement=dev\nrelease=5\n"); err != nil {
		t.Fatalf("same release same measurement: %v", err)
	}
}


func TestOneShotUnblockAndPasskeyAdd(t *testing.T) {
	v, p1, _, _ := setupPasskeyAccount(t)
	// Unblock requires the issued challenge and the nonce is single-use.
	fields := map[string]any{"account_id": "acct1", "agent_id": "agent-1", "blocked": false}
	nonce, chHex, err := v.IssueActionChallenge("acct1", "agent_blocked", fields)
	if err != nil {
		t.Fatal(err)
	}
	ch, _ := hex.DecodeString(chHex)
	a := assertWithCount(t, p1, ch, 0)
	if err := v.VerifyAgentBlockedOneShot(context.Background(), "acct1", "agent-1", false, nonce, a); err != nil {
		t.Fatalf("fresh unblock challenge: %v", err)
	}
	if err := v.VerifyAgentBlockedOneShot(context.Background(), "acct1", "agent-1", false, nonce, a); err == nil {
		t.Fatal("same unblock nonce must be single-use")
	}
	// A challenge for one agent cannot be used for another payload.
	fields2 := map[string]any{"account_id": "acct1", "agent_id": "agent-2", "blocked": false}
	n2, ch2Hex, _ := v.IssueActionChallenge("acct1", "agent_blocked", fields2)
	_ = n2
	ch2, _ := hex.DecodeString(ch2Hex)
	if err := v.VerifyAgentBlockedOneShot(context.Background(), "acct1", "agent-1", false, n2, assertWithCount(t, p1, ch2, 1)); err == nil {
		t.Fatal("challenge bound to agent-2 must not verify agent-1")
	}
	// Passkey add uses a one-time challenge too.
	fresh := newTestPasskey(t, "extra")
	pkFields := map[string]any{
		"account_id": "acct1",
		"passkey":    map[string]any{"id": fresh.pk.ID, "public_key": fresh.pk.PublicKey, "sign_count": uint32(0)},
	}
	pn, pchHex, err := v.IssueActionChallenge("acct1", "passkey_add", pkFields)
	if err != nil {
		t.Fatal(err)
	}
	pch, _ := hex.DecodeString(pchHex)
	pa := assertWithCount(t, p1, pch, 2)
	if err := v.AddPasskeyOneShot(context.Background(), "acct1", fresh.pk, pn, pa); err != nil {
		t.Fatalf("passkey add with challenge: %v", err)
	}
	if err := v.AddPasskeyOneShot(context.Background(), "acct1", fresh.pk, pn, pa); err == nil {
		t.Fatal("replayed passkey add nonce must be refused")
	}
	list, _ := v.ListPasskeys("acct1")
	if len(list) < 3 {
		t.Fatalf("passkey not added; have %d", len(list))
	}
}

func TestDamagedBlockedAndPauseRecordsFailClosed(t *testing.T) {
	v, _, _, keyID := setupPasskeyAccount(t)
	ctx := context.Background()
	if err := v.SetAgentBlocked(ctx, "acct1", "agent-1", false); err != nil {
		t.Fatal(err)
	}
	// Damage the blocked record: must read as blocked.
	sec := v.store.(*secureStore)
	base := sec.base.(*memStore)
	raw, _ := base.Get(ctx, blockedKey("acct1", "agent-1"))
	raw[len(raw)-1] ^= 0xff
	_ = base.Put(ctx, blockedKey("acct1", "agent-1"), raw)
	if !v.AgentBlocked(ctx, "acct1", "agent-1") {
		t.Fatal("damaged blocked record must fail closed to blocked")
	}
	// Never-blocked agent is not blocked.
	if v.AgentBlocked(ctx, "acct1", "agent-never") {
		t.Fatal("absent blocked record must mean not blocked")
	}
	// Pause marker damaged: must read as paused (resume needs a new signed version).
	if err := v.SetPausedRule(ctx, keyID, []byte("rules:\n  - service: \"*\"\n    decision: deny\n")); err != nil {
		t.Fatal(err)
	}
	mk := pauseMarkerKey(keyID)
	mraw, _ := base.Get(ctx, mk)
	mraw[len(mraw)-1] ^= 0xff
	_ = base.Put(ctx, mk, mraw)
	if !v.rulePaused(keyID) {
		t.Fatal("damaged pause marker must fail closed to paused")
	}
}
