package verify

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"

	"nexqloud-sealed/internal/receipt"
)

func TestVerifySwapReceiptSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}

	pkg := map[string]any{
		"schema":              receipt.SwapSchema,
		"receipt_id":          "rcpt_test",
		"timestamp":           "2026-12-09T00:00:00Z",
		"key_id":              "key_test",
		"account_id_hash":     "sha256:aaaa",
		"service":             "api.example.com",
		"method":              "POST",
		"target_host":         "api.example.com",
		"path":                "/v1/refunds",
		"status":              200,
		"enclave_measurement": "dev",
		"nonce":               hex.EncodeToString(nonce),
	}

	canonical, err := receipt.Canonicalize(pkg)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, canonical)

	receiptJSON, err := json.Marshal(map[string]any{
		"package":     pkg,
		"signature":   hex.EncodeToString(sig),
		"pubkey":      hex.EncodeToString(pub),
		"attestation": json.RawMessage("{}"),
		"cert_chain":  receipt.CertificateChain{},
		"nonce":       hex.EncodeToString(nonce),
		"log_index":   "42",
	})
	if err != nil {
		t.Fatal(err)
	}

	result := VerifySwapReceipt(receiptJSON, VerifyOpts{})
	if result.Error != "" {
		t.Fatalf("error: %s", result.Error)
	}
	if result.Schema != receipt.SwapSchema {
		t.Fatalf("schema = %q", result.Schema)
	}
	if result.LogIndex != "42" {
		t.Fatalf("log_index = %q", result.LogIndex)
	}
	if result.OverallOK {
		t.Fatal("expected overall failure for a dev (unattested) receipt")
	}

	byID := map[string]Check{}
	for _, c := range result.Checks {
		byID[c.ID] = c
	}
	if !byID["signature_valid"].OK {
		t.Fatalf("signature check failed: %s", byID["signature_valid"].Detail)
	}
	if !byID["swap_fields"].OK {
		t.Fatalf("swap_fields failed: %s", byID["swap_fields"].Detail)
	}
	if byID["hardware_genuine"].OK {
		t.Fatal("hardware check should fail for a dev receipt")
	}
}
