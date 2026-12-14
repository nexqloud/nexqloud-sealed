package vault

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"nexqloud-sealed/internal/devmode"
	"nexqloud-sealed/internal/enclave"
	"nexqloud-sealed/internal/receipt"
	"nexqloud-sealed/internal/tlog"
)

// SwapReceipt is the signed record of one gated call: the decision's context, an
// ed25519 signature over the JCS-canonical package, and the attestation binding
// the signing key to this enclave.
type SwapReceipt struct {
	Package     map[string]any           `json:"package"`
	Signature   string                   `json:"signature"`
	Pubkey      string                   `json:"pubkey"`
	Attestation json.RawMessage          `json:"attestation"`
	CertChain   receipt.CertificateChain `json:"cert_chain"`
	Nonce       string                   `json:"nonce"`
	LogIndex    string                   `json:"log_index,omitempty"`
}

func (v *Vault) signReceipt(box Box, method, targetHost, path string, status int, ruleSetHash, agentID string) (SwapReceipt, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return SwapReceipt{}, err
	}
	nonceHex := hex.EncodeToString(nonce)

	pkg := map[string]any{
		"schema":              receipt.SwapSchema,
		"receipt_id":          uuid.NewString(),
		"timestamp":           time.Now().UTC().Format(time.RFC3339),
		"key_id":              box.KeyID,
		"account_id_hash":     digest(box.AccountID),
		"service":             box.Service,
		"method":              method,
		"target_host":         targetHost,
		"path":                path,
		"status":              status,
		"decision":            DecisionAllow,
		"rule_set_hash":       ruleSetHash,
		"enclave_measurement": v.measurementHex,
	}
	if agentID != "" {
		pkg["agent_id"] = agentID
	}

	canonical, err := receipt.Canonicalize(pkg)
	if err != nil {
		return SwapReceipt{}, err
	}
	sig := ed25519.Sign(v.signPriv, canonical)
	sigHex := hex.EncodeToString(sig)

	attJSON, certChain, err := v.requestAttestation(nonce)
	if err != nil {
		return SwapReceipt{}, err
	}

	return SwapReceipt{
		Package:     pkg,
		Signature:   sigHex,
		Pubkey:      hex.EncodeToString(v.signPub),
		Attestation: attJSON,
		CertChain:   certChain,
		Nonce:       nonceHex,
		LogIndex:    tlog.AppendToLog(canonical, sigHex, v.signPriv),
	}, nil
}

// VerifySwapReceipt checks the ed25519 signature over the JCS-canonical package.
// It is the local half of the W3 proof; W5 adds the Rekor/TSA log and the
// VCEK-chain check a third party runs.
func VerifySwapReceipt(r SwapReceipt) bool {
	pub, err := hex.DecodeString(r.Pubkey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := hex.DecodeString(r.Signature)
	if err != nil {
		return false
	}
	canonical, err := receipt.Canonicalize(r.Package)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), canonical, sig)
}

// requestAttestation returns the SEV-SNP report JSON and certificate chain for a
// nonce. In dev mode there is no report, so both come back empty.
func (v *Vault) requestAttestation(nonce []byte) (json.RawMessage, receipt.CertificateChain, error) {
	att, err := enclave.RequestReport(v.signPub, nonce)
	if err != nil {
		if !devmode.Enabled() {
			return nil, receipt.CertificateChain{}, err
		}
		return json.RawMessage("{}"), receipt.CertificateChain{}, nil
	}
	attJSON, err := receipt.MarshalAttestation(att)
	if err != nil {
		return nil, receipt.CertificateChain{}, err
	}
	return attJSON, receipt.EncodeCertificateChain(att.CertificateChain), nil
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}
