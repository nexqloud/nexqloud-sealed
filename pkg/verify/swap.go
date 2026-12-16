package verify

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/go-sev-guest/proto/sevsnp"
	"google.golang.org/protobuf/encoding/protojson"

	"nexqloud-sealed/internal/receipt"
)

// VerifySwapReceipt verifies a sealed-gate-swap/1 receipt: the ed25519 signature
// over the JCS-canonical package, the AMD hardware chain, the key binding, and
// the measurement consistency. The Rekor log index is reported, not re-checked.
func VerifySwapReceipt(receiptJSON []byte, opts VerifyOpts) ReceiptResult {
	var wrapper ReceiptFile
	if err := json.Unmarshal(receiptJSON, &wrapper); err != nil {
		return ReceiptResult{Error: fmt.Sprintf("parse receipt: %v", err)}
	}
	return verifySwapReceipt(wrapper, opts)
}

func verifySwapReceipt(wrapper ReceiptFile, opts VerifyOpts) ReceiptResult {
	result := ReceiptResult{
		LogIndex: wrapper.LogIndex,
		Schema:   receipt.SwapSchema,
	}
	if wrapper.Package == nil {
		result.Error = "missing package"
		return result
	}
	if id, ok := wrapper.Package["receipt_id"].(string); ok {
		result.ReceiptID = id
	}

	pub, err := hex.DecodeString(wrapper.Pubkey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		result.Error = "invalid pubkey"
		return result
	}
	publicKey := ed25519.PublicKey(pub)

	nonceHex, _ := wrapper.Package["nonce"].(string)
	if nonceHex == "" {
		nonceHex = wrapper.Nonce
	}
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil || len(nonce) != 32 {
		result.Error = "invalid nonce"
		return result
	}

	att := &sevsnp.Attestation{}
	if len(wrapper.Attestation) > 0 && string(wrapper.Attestation) != "{}" {
		if err := protojson.Unmarshal(wrapper.Attestation, att); err != nil {
			result.Error = fmt.Sprintf("parse attestation: %v", err)
			return result
		}
	}

	roots := pickHardwareRoots(att, opts.RootsCatalog)

	result.Checks = append(result.Checks,
		checkSignature(wrapper, publicKey),
		checkHardware(att, wrapper.CertChain, roots),
		checkKeyBinding(att, wrapper.CertChain, publicKey, nonce),
		checkSwapFields(wrapper.Package),
		checkSwapMeasurement(wrapper.Package, att),
		checkCodeLegit(wrapper.Package, att, opts),
	)

	result.OverallOK = true
	for _, c := range result.Checks {
		if !c.OK {
			result.OverallOK = false
			break
		}
	}
	return result
}

func checkSwapFields(pkg map[string]any) Check {
	check := Check{ID: "swap_fields", Label: "Swap Fields"}
	for _, field := range []string{"key_id", "account_id_hash", "service", "method", "target_host", "path", "status"} {
		if _, ok := pkg[field]; !ok {
			check.Detail = "missing " + field
			return check
		}
	}
	check.OK = true
	check.Detail = "swap receipt fields present"
	return check
}

func checkSwapMeasurement(pkg map[string]any, att *sevsnp.Attestation) Check {
	check := Check{ID: "measurement_consistent", Label: "Measurement Consistent"}
	pkgMeas, _ := pkg["enclave_measurement"].(string)
	pkgMeas = strings.ToLower(strings.TrimSpace(pkgMeas))
	reportMeas := ""
	if att != nil && att.Report != nil && len(att.Report.Measurement) > 0 {
		reportMeas = hex.EncodeToString(att.Report.Measurement)
	}
	if pkgMeas == "" {
		check.Detail = "missing enclave_measurement"
		return check
	}
	check.Hash = truncateHex(pkgMeas)
	if reportMeas != "" && reportMeas != pkgMeas {
		check.Detail = "package enclave_measurement != attestation MEASUREMENT"
		return check
	}
	check.OK = true
	check.Detail = "measurement consistent with attestation"
	return check
}
