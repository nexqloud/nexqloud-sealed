package vault

import (
	"context"
	"testing"
)

func TestImportLockedBoxRestoresSealedRules(t *testing.T) {
	ctx := context.Background()
	deny := "rules:\n  - service: \"*\"\n    decision: deny\n"
	a := NewTestVault(t)
	env := testEnvelope(t, a, "acct1", "api.stripe.com", "sk_live_secret_value", func(p *SealedKeyPayload) {
		p.Rules = deny
	})
	keyID, locked, wrapped, err := a.SealKeyLocked("acct1", "api.stripe.com", env, "key_restore0000001")
	if err != nil {
		t.Fatal(err)
	}

	b := NewTestVault(t)
	if _, _, err := b.ImportLockedBox("acct1", "api.stripe.com", keyID, locked, wrapped); err != nil {
		t.Fatal(err)
	}
	ver, rule := b.RuleVersion(keyID)
	if ver != 0 || rule != deny {
		t.Fatalf("restored rule version %d rule %q", ver, rule)
	}
	got, err := b.GetRule(ctx, keyID)
	if err != nil || string(got) != deny {
		t.Fatalf("restored rule = %q, %v", got, err)
	}

	c := NewTestVault(t)
	if err := c.store.Put(ctx, "rulever:"+keyID, mustJSON(ruleVersionRecord{Version: 5, Rule: "signed"})); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ImportLockedBox("acct1", "api.stripe.com", keyID, locked, wrapped); err != nil {
		t.Fatal(err)
	}
	if ver, rule := c.RuleVersion(keyID); ver != 5 || rule != "signed" {
		t.Fatalf("existing rule overwritten: version %d rule %q", ver, rule)
	}
}
