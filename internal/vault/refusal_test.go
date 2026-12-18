package vault

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestStripeDenyUsesStripeErrorShape(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	const host = "api.stripe.com"
	pub, err := ParseSealPublicKey(v.SealPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	env := wrapTestKey(t, pub, "acct1", []string{host}, "sk_live_test")
	keyID, err := v.SealKey("acct1", host, env)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.SetRule(context.Background(), keyID, []byte("rules:\n  - service: \"*\"\n    methods: [DELETE]\n    decision: deny\n  - service: \"*\"\n    decision: allow\n")); err != nil {
		t.Fatal(err)
	}
	if err := v.RegisterStandin(context.Background(), "sbk_live_stripe_deny", "acct1", keyID); err != nil {
		t.Fatal(err)
	}
	door := NewDoor(v)

	rec := doGated(door, "sbk_live_stripe_deny", host, http.MethodDelete, "/v1/customers/cus_1", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if _, ok := body["type"]; ok {
		t.Fatalf("stripe shape has outer type: %s", rec.Body.String())
	}
	errObj, ok := body["error"].(map[string]any)
	if !ok {
		t.Fatalf("missing error object: %s", rec.Body.String())
	}
	if errObj["type"] != "invalid_request_error" {
		t.Fatalf("error.type = %v, want invalid_request_error", errObj["type"])
	}
	if errObj["code"] != "sealedbox_deny" {
		t.Fatalf("error.code = %v, want sealedbox_deny", errObj["code"])
	}
	if errObj["decision"] != "deny" {
		t.Fatalf("error.decision = %v, want deny", errObj["decision"])
	}
	if _, ok := errObj["approval_id"]; ok {
		t.Fatalf("deny carries approval_id: %s", rec.Body.String())
	}
}

func TestHoldUsesDefaultErrorShapeAndApprovalHeader(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	const host = "pay.example.com"
	pub, err := ParseSealPublicKey(v.SealPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	env := wrapTestKey(t, pub, "acct1", []string{host}, "sk_live_test")
	keyID, err := v.SealKey("acct1", host, env)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.SetRule(context.Background(), keyID, []byte("rules:\n  - service: \"*\"\n    methods: [POST]\n    path: /v1/refunds\n    field: amount\n    gt: 100\n    decision: hold\n  - service: \"*\"\n    decision: allow\n")); err != nil {
		t.Fatal(err)
	}
	if err := v.RegisterStandin(context.Background(), "sbk_live_hold", "acct1", keyID); err != nil {
		t.Fatal(err)
	}
	door := NewDoor(v)

	rec := doGated(door, "sbk_live_hold", host, http.MethodPost, "/v1/refunds", `{"amount":250}`)
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Type  string `json:"type"`
		Error struct {
			Type       string `json:"type"`
			Code       string `json:"code"`
			Message    string `json:"message"`
			Decision   string `json:"decision"`
			ApprovalID string `json:"approval_id"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Type != "error" {
		t.Fatalf("type = %q, want error", body.Type)
	}
	if body.Error.Type != "sealedbox_hold" || body.Error.Code != "sealedbox_hold" {
		t.Fatalf("error type/code = %q/%q, want sealedbox_hold", body.Error.Type, body.Error.Code)
	}
	if body.Error.Decision != "hold" {
		t.Fatalf("error.decision = %q, want hold", body.Error.Decision)
	}
	if !strings.HasPrefix(body.Error.ApprovalID, "apr_") {
		t.Fatalf("error.approval_id = %q, want apr_ id", body.Error.ApprovalID)
	}
	if got := rec.Header().Get("SealedBox-Approval"); got != body.Error.ApprovalID {
		t.Fatalf("SealedBox-Approval = %q, want %q", got, body.Error.ApprovalID)
	}
	if !strings.Contains(body.Error.Message, body.Error.ApprovalID) {
		t.Fatalf("message %q does not name approval %q", body.Error.Message, body.Error.ApprovalID)
	}
}
