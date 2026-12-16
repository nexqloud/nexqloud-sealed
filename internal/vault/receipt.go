package vault

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/google/uuid"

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

// nextSeq returns the per-account receipt number for this boot.
func (v *Vault) nextSeq(accountID string) uint64 {
	v.seqMu.Lock()
	defer v.seqMu.Unlock()
	if v.seq == nil {
		v.seq = map[string]uint64{}
	}
	v.seq[accountID]++
	return v.seq[accountID]
}

// bootAttestation returns the cached hardware report for this boot (one report
// per boot for the signing key; every receipt reuses it).
func (v *Vault) bootAttestation() (json.RawMessage, receipt.CertificateChain) {
	if len(v.bootAttest) == 0 {
		return json.RawMessage("{}"), receipt.CertificateChain{}
	}
	return v.bootAttest, v.bootCertChain
}

func (v *Vault) signPackage(pkg map[string]any) (SwapReceipt, error) {
	canonical, err := receipt.Canonicalize(pkg)
	if err != nil {
		return SwapReceipt{}, err
	}
	sig := ed25519.Sign(v.signPriv, canonical)
	sigHex := hex.EncodeToString(sig)

	attJSON, certChain := v.bootAttestation()
	// Public logging is background and batched: no call waits on Rekor.
	tlog.AppendToLogAsync(canonical, sigHex, v.signPriv)

	return SwapReceipt{
		Package:     pkg,
		Signature:   sigHex,
		Pubkey:      hex.EncodeToString(v.signPub),
		Attestation: attJSON,
		CertChain:   certChain,
		Nonce:       hex.EncodeToString(v.bootNonce),
	}, nil
}

func (v *Vault) signReceipt(box Box, method, targetHost, path string, status int, ruleSetHash, agentID string) (SwapReceipt, error) {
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
		"key_used":            true,
		"rule_set_hash":       ruleSetHash,
		"enclave_measurement": v.measurementHex,
		"receipt_seq":         v.nextSeq(box.AccountID),
		"boot_id":             v.bootID,
	}
	if agentID != "" {
		pkg["agent_id"] = agentID
	}
	return v.signPackage(pkg)
}

// signDecisionReceipt signs a receipt for a decision where no key was used
// (hold/deny/limit/stopped/blocked). Same shape as a swap receipt.
func (v *Vault) signDecisionReceipt(accountID, keyID, service, method, targetHost, path string, status int, decision Decision, ruleSetHash, agentID, approvalID string) (SwapReceipt, error) {
	pkg := map[string]any{
		"schema":              receipt.SwapSchema,
		"receipt_id":          uuid.NewString(),
		"timestamp":           time.Now().UTC().Format(time.RFC3339),
		"key_id":              keyID,
		"account_id_hash":     digest(accountID),
		"service":             service,
		"method":              method,
		"target_host":         targetHost,
		"path":                path,
		"status":              status,
		"decision":            string(decision),
		"key_used":            false,
		"rule_set_hash":       ruleSetHash,
		"enclave_measurement": v.measurementHex,
		"receipt_seq":         v.nextSeq(accountID),
		"boot_id":             v.bootID,
	}
	if agentID != "" {
		pkg["agent_id"] = agentID
	}
	if approvalID != "" {
		pkg["approval_id"] = approvalID
	}
	return v.signPackage(pkg)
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


func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}
