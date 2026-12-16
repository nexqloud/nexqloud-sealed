package vault

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
)

const testPasskeyOrigin = "https://app.sealedbox.ai"
const testPasskeyRPID = "app.sealedbox.ai"

type testPasskey struct {
	credID string
	key    *ecdsa.PrivateKey
	count  uint32
	pk     Passkey
}

func newTestPasskey(t *testing.T, label string) *testPasskey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	idRaw := make([]byte, 16)
	_, _ = rand.Read(idRaw)
	credID := base64.RawURLEncoding.EncodeToString(idRaw)
	pubRaw := elliptic.Marshal(elliptic.P256(), key.X, key.Y)
	return &testPasskey{
		credID: credID,
		key:    key,
		pk: Passkey{
			ID:        credID,
			PublicKey: base64.StdEncoding.EncodeToString(pubRaw),
			Label:     label,
		},
	}
}

func (p *testPasskey) assert(t *testing.T, challenge []byte) Assertion {
	t.Helper()
	p.count++
	rpHash := sha256.Sum256([]byte(testPasskeyRPID))
	auth := make([]byte, 0, 37)
	auth = append(auth, rpHash[:]...)
	auth = append(auth, 0x05) // UP + UV
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], p.count)
	auth = append(auth, cnt[:]...)
	cd, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin":    testPasskeyOrigin,
	})
	sum := sha256.Sum256(cd)
	signed := append(append([]byte{}, auth...), sum[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return Assertion{
		CredentialID:      p.credID,
		AuthenticatorData: base64.StdEncoding.EncodeToString(auth),
		ClientDataJSON:    base64.StdEncoding.EncodeToString(cd),
		Signature:         base64.StdEncoding.EncodeToString(sig),
	}
}

func setupPasskeyAccount(t *testing.T) (*Vault, *testPasskey, *testPasskey, string) {
	t.Helper()
	t.Setenv("NEXQLOUD_DEV", "1")
	t.Setenv("NEXQLOUD_PASSKEY_ORIGINS", testPasskeyOrigin)
	t.Setenv("NEXQLOUD_PASSKEY_RPID", testPasskeyRPID)
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	pk1 := newTestPasskey(t, "laptop")
	pk2 := newTestPasskey(t, "phone")
	pub, _ := ParseSealPublicKey(v.SealPublicKey())
	env, err := WrapSealedKey(pub, SealedKeyPayload{
		AccountID: "acct1", Hosts: []string{"api.stripe.com"}, Auth: AuthSpec{Kind: "bearer"}, Key: "k",
		Passkeys: []Passkey{pk1.pk, pk2.pk}, RecoveryHash: recoveryHashA,
		Rules: "rules:\n  - service: \"*\"\n    decision: deny\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	keyID, _, _, err := v.SealKeyLocked("acct1", "api.stripe.com", env, "")
	if err != nil {
		t.Fatalf("seal with passkeys: %v", err)
	}
	if !v.HasPasskeys("acct1") {
		t.Fatal("passkeys not pinned")
	}
	return v, pk1, pk2, keyID
}

func TestRuleChangeNeedsSignedPasskey(t *testing.T) {
	v, pk1, _, keyID := setupPasskeyAccount(t)
	// The very first rule (creation preset) may arrive unsigned if restrictive.
	if err := v.SetRule(context.Background(), keyID, []byte("rules:\n  - service: \"*\"\n    decision: deny\n")); err != nil {
		t.Fatalf("initial restrictive rule: %v", err)
	}
	rule := "rules:\n  - service: \"*\"\n    decision: allow\n"
	if err := v.SetRule(context.Background(), keyID, []byte(rule)); !errors.Is(err, errSignedRuleRequired) {
		t.Fatalf("unsigned loosening rule change: err = %v, want errSignedRuleRequired", err)
	}
	ch, _ := ruleChallenge("acct1", keyID, rule, 1)
	if err := v.SetSignedRule(context.Background(), "acct1", keyID, rule, 1, pk1.assert(t, ch)); err != nil {
		t.Fatalf("signed rule v1: %v", err)
	}
	// Same version + same rule (reconcile re-push) is accepted without a fresh assertion.
	if err := v.SetSignedRule(context.Background(), "acct1", keyID, rule, 1, Assertion{}); err != nil {
		t.Fatalf("re-push same version: %v", err)
	}
	// Same version with a different rule is refused.
	if err := v.SetSignedRule(context.Background(), "acct1", keyID, "rules:\n  - service: \"*\"\n    decision: hold\n", 1, pk1.assert(t, ch)); err == nil {
		t.Fatal("same version with a changed rule must be refused")
	}
	// A purely restrictive rule (pause/refuse-all) may still be pushed unsigned.
	if err := v.SetRule(context.Background(), keyID, []byte("rules:\n  - service: \"*\"\n    decision: deny\n")); err != nil {
		t.Fatalf("unsigned restrictive pause rule: %v", err)
	}
	// Re-pushing the signed rule restores it.
	if err := v.SetSignedRule(context.Background(), "acct1", keyID, rule, 1, Assertion{}); err != nil {
		t.Fatalf("signed rule restore after pause: %v", err)
	}
	// A newer version is accepted and an old one replayed afterwards is refused.
	rule2 := "rules:\n  - service: \"*\"\n    decision: deny\n"
	ch2, _ := ruleChallenge("acct1", keyID, rule2, 2)
	if err := v.SetSignedRule(context.Background(), "acct1", keyID, rule2, 2, pk1.assert(t, ch2)); err != nil {
		t.Fatalf("signed rule v2: %v", err)
	}
	if err := v.SetSignedRule(context.Background(), "acct1", keyID, rule, 1, pk1.assert(t, ch)); err == nil {
		t.Fatal("old rule version replay must be refused")
	}
	// Bad signature fails.
	bad, _ := ruleChallenge("acct1", keyID, rule2, 3)
	a := pk1.assert(t, bad)
	a.Signature = base64.StdEncoding.EncodeToString([]byte("bogus"))
	if err := v.SetSignedRule(context.Background(), "acct1", keyID, rule2, 3, a); err == nil {
		t.Fatal("bad signature must be refused")
	}
}

func TestRuleIDsAndStandinsMustBelongToASealedKey(t *testing.T) {
	v, _, _, keyID := setupPasskeyAccount(t)
	// An invented rule id cannot receive an unsigned rule on a passkey account.
	if err := v.SetSignedRule(context.Background(), "acct1", "rule_invented", "rules:\n  - service: \"*\"\n    decision: allow\n", 0, Assertion{}); err == nil {
		t.Fatal("unsigned rule on an invented rule id must be refused")
	}
	// A stand-in cannot point at an invented rule id either.
	if err := v.RegisterStandin(context.Background(), "sbk_fake", "acct1", "rule_invented", ""); err == nil {
		t.Fatal("stand-in for an invented rule id must be refused")
	}
	// The real sealed key still accepts its stand-in and initial unsigned rule.
	if err := v.RegisterStandin(context.Background(), "sbk_real", "acct1", keyID, ""); err != nil {
		t.Fatalf("stand-in for the sealed key: %v", err)
	}
	if rules, err := v.GetRule(context.Background(), keyID); err != nil || len(rules) == 0 {
		t.Fatalf("sealed envelope must store initial rules: %v", err)
	}
}

func TestAddPasskeyNeedsExistingPasskey(t *testing.T) {
	v, pk1, _, _ := setupPasskeyAccount(t)
	pk3 := newTestPasskey(t, "yubikey")
	ch, _ := passkeyAddChallenge("acct1", pk3.pk)
	if err := v.AddPasskey("acct1", pk3.pk, pk1.assert(t, ch)); err != nil {
		t.Fatalf("add passkey with assertion: %v", err)
	}
	// Without a valid assertion it is refused.
	pk4 := newTestPasskey(t, "other")
	ch4, _ := passkeyAddChallenge("acct1", pk4.pk)
	if err := v.AddPasskey("acct1", pk4.pk, Assertion{}); err == nil {
		t.Fatal("add passkey without assertion must be refused")
	}
	_ = ch4

	// Account with no passkeys cannot add one through this endpoint.
	if err := v.AddPasskey("acct-nopasskey", pk4.pk, Assertion{}); err == nil {
		t.Fatal("account without passkeys must not add one via /passkeys")
	}
}

func TestPasskeyAssertionReplayAndChallenges(t *testing.T) {
	v, pk1, _, _ := setupPasskeyAccount(t)
	ch, _ := approvalChallenge("acct1", "apr_1", "approve")
	a := pk1.assert(t, ch)
	if err := v.VerifyApprovalDecision("acct1", "apr_1", "approve", a); err != nil {
		t.Fatalf("first assertion: %v", err)
	}
	// Replaying the same assertion (sign count did not advance) fails.
	if err := v.VerifyApprovalDecision("acct1", "apr_1", "approve", a); err == nil {
		t.Fatal("replayed passkey assertion must fail")
	}
	// Assertion for a different approval id fails.
	ch2, _ := approvalChallenge("acct1", "apr_2", "approve")
	if err := v.VerifyApprovalDecision("acct1", "apr_2", "approve", pk1.assert(t, ch2)); err != nil {
		t.Fatalf("fresh assertion: %v", err)
	}
	// Unblock challenge.
	ch3, _ := agentBlockedChallenge("acct1", "agent-1", false)
	if err := v.VerifyAgentBlocked("acct1", "agent-1", false, pk1.assert(t, ch3)); err != nil {
		t.Fatalf("unblock assertion: %v", err)
	}
	// Wrong origin fails.
	t.Setenv("NEXQLOUD_PASSKEY_ORIGINS", "https://evil.example")
	ch4, _ := approvalChallenge("acct1", "apr_3", "approve")
	if err := v.VerifyApprovalDecision("acct1", "apr_3", "approve", pk1.assert(t, ch4)); err == nil {
		t.Fatal("assertion from an unknown origin must fail")
	}
}

func TestSetupNeedsPasskeyAndRecovery(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	t.Setenv("NEXQLOUD_PASSKEY_ORIGINS", testPasskeyOrigin)
	t.Setenv("NEXQLOUD_PASSKEY_RPID", testPasskeyRPID)
	v, _ := New()
	one := newTestPasskey(t, "only")
	pub, _ := ParseSealPublicKey(v.SealPublicKey())

	// One passkey without a recovery code is refused.
	env, _ := WrapSealedKey(pub, SealedKeyPayload{
		AccountID: "acct1", Hosts: []string{"api.stripe.com"}, Auth: AuthSpec{Kind: "bearer"}, Key: "k",
		Passkeys: []Passkey{one.pk},
	})
	if _, _, _, err := v.SealKeyLocked("acct1", "api.stripe.com", env, ""); err == nil {
		t.Fatal("setup without a recovery code must be refused")
	}

	// One passkey plus a recovery code is enough.
	v2, _ := New()
	pub2, _ := ParseSealPublicKey(v2.SealPublicKey())
	env, _ = WrapSealedKey(pub2, SealedKeyPayload{
		AccountID: "acct1", Hosts: []string{"api.stripe.com"}, Auth: AuthSpec{Kind: "bearer"}, Key: "k",
		Passkeys: []Passkey{one.pk}, RecoveryHash: recoveryHashA,
	})
	if _, _, _, err := v2.SealKeyLocked("acct1", "api.stripe.com", env, ""); err != nil {
		t.Fatalf("setup with one passkey and a recovery code: %v", err)
	}
}

func TestRecoveryResetsPasskeys(t *testing.T) {
	v, pk1, _, _ := setupPasskeyAccount(t)
	fresh := newTestPasskey(t, "new-phone")
	if err := v.ResetPasskeysWithRecovery("acct1", []Passkey{fresh.pk}, recoveryHashB, recoveryHashB); err == nil {
		t.Fatal("wrong recovery code must be refused")
	}
	if err := v.ResetPasskeysWithRecovery("acct1", []Passkey{fresh.pk}, recoveryHashA, recoveryHashB); err != nil {
		t.Fatalf("recovery reset: %v", err)
	}
	// Old passkey is gone; the new one works and the recovery code is rotated.
	ch, _ := approvalChallenge("acct1", "apr_1", "approve")
	if err := v.VerifyApprovalDecision("acct1", "apr_1", "approve", pk1.assert(t, ch)); err == nil {
		t.Fatal("old passkey must no longer verify after reset")
	}
	if err := v.VerifyApprovalDecision("acct1", "apr_1", "approve", fresh.assert(t, ch)); err != nil {
		t.Fatalf("new passkey after reset: %v", err)
	}
	if err := v.ResetPasskeysWithRecovery("acct1", []Passkey{fresh.pk}, recoveryHashA, recoveryHashC); err == nil {
		t.Fatal("old recovery code must be single-use")
	}
}

const (
	recoveryHashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	recoveryHashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	recoveryHashC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

var _ = http.MethodGet

var _ = http.MethodGet
