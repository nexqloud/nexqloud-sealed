package vault

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestStateStatusReportsHeldIDs(t *testing.T) {
	v := NewTestVault(t)
	ctx := context.Background()
	deny := "rules:\n  - service: \"*\"\n    decision: deny\n"
	env := testEnvelope(t, v, "acct1", "api.stripe.com", "sk_live_secret_value", func(p *SealedKeyPayload) {
		p.Rules = deny
	})
	keyID, _, _, err := v.SealKeyLocked("acct1", "api.stripe.com", env, "key_status00000001")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.RegisterStandin(ctx, "sbk_status_test", "acct1", keyID); err != nil {
		t.Fatal(err)
	}
	if err := v.SetAgentBlocked(ctx, "acct1", "agent1", true); err != nil {
		t.Fatal(err)
	}
	if err := v.SetAgentBlocked(ctx, "acct1", "agent2", false); err != nil {
		t.Fatal(err)
	}
	if err := v.SetPausedRule(ctx, keyID, []byte(deny)); err != nil {
		t.Fatal(err)
	}
	hash := gateKeyHash("sbg_live_status_test")
	if err := v.ReplaceGateKeys(ctx, "acct1", "agent1", []GateKeyInput{{Hash: hash}}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.EnsureChipSecrets([]string{"vault.local"}); err != nil {
		t.Fatal(err)
	}

	st, err := v.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.BootID == "" || st.BootID != v.BootID() {
		t.Fatalf("boot id = %q", st.BootID)
	}
	if len(st.KeyIDs) != 1 || st.KeyIDs[0] != keyID {
		t.Fatalf("key ids = %v", st.KeyIDs)
	}
	wantFP := standinFingerprint("sbk_status_test")
	if len(st.StandinFingerprints) != 1 || st.StandinFingerprints[0] != wantFP {
		t.Fatalf("stand-in fingerprints = %v", st.StandinFingerprints)
	}
	if len(st.Blocked) != 1 || st.Blocked[0].AccountID != "acct1" || st.Blocked[0].AgentID != "agent1" {
		t.Fatalf("blocked = %v", st.Blocked)
	}
	if len(st.GateKeyHashes) != 1 || st.GateKeyHashes[0] != hash {
		t.Fatalf("gate key hashes = %v", st.GateKeyHashes)
	}
	if st.RuleVersions[keyID] != 0 {
		t.Fatalf("rule versions = %v", st.RuleVersions)
	}
	if len(st.PausedKeyIDs) != 1 || st.PausedKeyIDs[0] != keyID {
		t.Fatalf("paused = %v", st.PausedKeyIDs)
	}
	if !st.ChipSecrets.GateCAKey || !st.ChipSecrets.TLSKey {
		t.Fatalf("chip secrets = %+v", st.ChipSecrets)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "sk_live_secret_value") || strings.Contains(string(raw), "decision: deny") || strings.Contains(string(raw), "sbk_status_test") {
		t.Fatalf("status leaked secret material: %s", raw)
	}
}
