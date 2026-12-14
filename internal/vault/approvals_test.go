package vault

import (
	"context"
	"testing"
	"time"
)

func TestHandleApprovalLifecycle(t *testing.T) {
	ctx := context.Background()
	v := &Vault{store: newMemStore()}

	outcome, ap, err := v.ResolveHold(ctx, "acct", "key_1", "api.stripe.com", "POST", "/v1/refunds", []byte(`{"amount":200}`))
	if err != nil {
		t.Fatalf("ResolveHold: %v", err)
	}
	if outcome != ApprovalWaiting || ap.State != ApprovalWaiting || ap.ID == "" {
		t.Fatalf("want waiting with id, got %q %+v", outcome, ap)
	}

	// Same request while waiting returns the same approval.
	outcome, again, err := v.ResolveHold(ctx, "acct", "key_1", "api.stripe.com", "POST", "/v1/refunds", []byte(`{"amount":200}`))
	if err != nil || outcome != ApprovalWaiting || again.ID != ap.ID {
		t.Fatalf("retry while waiting: %q %+v %v", outcome, again, err)
	}

	// A different body is a different request and gets its own approval.
	_, other, err := v.ResolveHold(ctx, "acct", "key_1", "api.stripe.com", "POST", "/v1/refunds", []byte(`{"amount":50}`))
	if err != nil || other.ID == ap.ID {
		t.Fatalf("different body should create a separate approval: %+v %v", other, err)
	}

	if _, err := v.DecideApproval(ctx, "acct", ap.ID, "approve", "zack"); err != nil {
		t.Fatalf("decide: %v", err)
	}
	if _, err := v.DecideApproval(ctx, "acct", ap.ID, "refuse", "zack"); err != ErrApprovalDecided {
		t.Fatalf("second decide should conflict, got %v", err)
	}

	// The approved request proceeds once.
	outcome, _, err = v.ResolveHold(ctx, "acct", "key_1", "api.stripe.com", "POST", "/v1/refunds", []byte(`{"amount":200}`))
	if err != nil || outcome != ApprovalApproved {
		t.Fatalf("approved retry: %q %v", outcome, err)
	}
	// A second retry is a fresh hold.
	outcome, fresh, err := v.ResolveHold(ctx, "acct", "key_1", "api.stripe.com", "POST", "/v1/refunds", []byte(`{"amount":200}`))
	if err != nil || outcome != ApprovalWaiting || fresh.ID == ap.ID {
		t.Fatalf("after consume should hold anew: %q %+v %v", outcome, fresh, err)
	}

	// Refusing a request denies its retries until expiry.
	if _, err := v.DecideApproval(ctx, "acct", other.ID, "refuse", "zack"); err != nil {
		t.Fatalf("refuse: %v", err)
	}
	outcome, _, err = v.ResolveHold(ctx, "acct", "key_1", "api.stripe.com", "POST", "/v1/refunds", []byte(`{"amount":50}`))
	if err != nil || outcome != "denied" {
		t.Fatalf("refused retry should deny: %q %v", outcome, err)
	}

	list, err := v.ListApprovals(ctx, "acct")
	if err != nil || len(list) < 2 {
		t.Fatalf("list: %v %d", err, len(list))
	}
}

func TestApprovalExpires(t *testing.T) {
	ctx := context.Background()
	v := &Vault{store: newMemStore()}
	_, ap, err := v.ResolveHold(ctx, "acct", "key_1", "api.stripe.com", "GET", "/v1/balance", nil)
	if err != nil {
		t.Fatal(err)
	}
	ap.ExpiresAt = time.Now().UTC().Add(-time.Second)
	if err := v.saveApproval(ctx, ap); err != nil {
		t.Fatal(err)
	}
	if _, err := v.DecideApproval(ctx, "acct", ap.ID, "approve", "zack"); err != ErrApprovalExpired {
		t.Fatalf("want expired, got %v", err)
	}
	outcome, fresh, err := v.ResolveHold(ctx, "acct", "key_1", "api.stripe.com", "GET", "/v1/balance", nil)
	if err != nil || outcome != ApprovalWaiting || fresh.ID == ap.ID {
		t.Fatalf("expired hold should create a new approval: %q %v", outcome, err)
	}
}
