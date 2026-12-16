package verify

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/go-sev-guest/proto/sevsnp"
	"google.golang.org/protobuf/encoding/protojson"

	"nexqloud-sealed/internal/receipt"
	iv "nexqloud-sealed/internal/verify"
)

const gateAttestDomain = "sealedbox-attest/2"

// GateAttestationDoc is the /attest response: the report, the AMD cert chain
// and the public keys the browser seals to. The keys are trusted only because
// report_data binds them.
type GateAttestationDoc struct {
	Report        json.RawMessage          `json:"report"`
	CertChain     receipt.CertificateChain `json:"cert_chain"`
	SigningPubkey string                   `json:"signing_pubkey"`
	SealPubkey    string                   `json:"seal_pubkey"`
	Nonce         string                   `json:"nonce"`
}

// GateReportDataV2 is the expected report_data for the given keys and nonce.
func GateReportDataV2(signingPub, sealPub, nonce []byte) [64]byte {
	h := sha512.New()
	h.Write([]byte(gateAttestDomain))
	h.Write(signingPub)
	h.Write(sealPub)
	h.Write(nonce)
	var out [64]byte
	copy(out[:], h.Sum(nil))
	return out
}

// VerifyGateAttestation verifies /attest before the browser encrypts a key to
// it: AMD chain + report signature, debug off, measurement on the published
// list, and report_data binding both keys and the caller's nonce. The plain
// JSON dev/measurement fields are ignored.
func VerifyGateAttestation(attJSON []byte, expectedNonceHex string, opts VerifyOpts) ReceiptResult {
	result := ReceiptResult{Schema: "gate-attest/2"}

	var doc GateAttestationDoc
	if err := json.Unmarshal(attJSON, &doc); err != nil {
		result.Error = fmt.Sprintf("parse attestation: %v", err)
		return result
	}

	nonce, err := hex.DecodeString(strings.TrimSpace(expectedNonceHex))
	if err != nil || len(nonce) != 32 {
		result.Error = "expected nonce must be 32 bytes of hex"
		return result
	}

	signingPub, err := hex.DecodeString(strings.TrimSpace(doc.SigningPubkey))
	if err != nil || len(signingPub) != 32 {
		result.Error = "invalid signing_pubkey"
		return result
	}
	sealPub, err := hex.DecodeString(strings.TrimSpace(doc.SealPubkey))
	if err != nil || len(sealPub) == 0 {
		result.Error = "invalid seal_pubkey"
		return result
	}

	att := &sevsnp.Attestation{}
	if len(doc.Report) > 0 && string(doc.Report) != "{}" && string(doc.Report) != "null" {
		if err := protojson.Unmarshal(doc.Report, att); err != nil {
			result.Error = fmt.Sprintf("parse report: %v", err)
			return result
		}
	}
	if att.Report == nil {
		result.Error = "gate returned no hardware report (dev mode)"
		return result
	}

	roots := pickHardwareRoots(att, opts.RootsCatalog)

	result.Checks = append(result.Checks,
		gateCheckHardware(att, doc.CertChain, roots),
		gateCheckDebugOff(att),
		gateCheckMeasurement(att, opts.Measurements),
		gateCheckBinding(att, signingPub, sealPub, nonce),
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

func gateCheckHardware(att *sevsnp.Attestation, chain receipt.CertificateChain, roots iv.HardwareRoots) Check {
	c := checkHardware(att, chain, roots)
	c.ID = "gate_hardware_genuine"
	c.Label = "Real AMD SEV-SNP hardware"
	return c
}

func gateCheckDebugOff(att *sevsnp.Attestation) Check {
	c := Check{ID: "gate_debug_off", Label: "Guest debug disabled"}
	const policyDebugBit = 19
	if att == nil || att.Report == nil {
		c.Detail = "missing attestation report"
		return c
	}
	if att.Report.Policy&(1<<policyDebugBit) != 0 {
		c.Detail = "guest policy allows debug; refusing"
		return c
	}
	c.OK = true
	c.Detail = "debug is disabled in the guest policy"
	return c
}

func gateCheckMeasurement(att *sevsnp.Attestation, measurements []string) Check {
	c := Check{ID: "gate_measurement", Label: "Published measurement"}
	if att == nil || att.Report == nil || len(att.Report.Measurement) == 0 {
		c.Detail = "missing measurement"
		return c
	}
	got := hex.EncodeToString(att.Report.Measurement)
	c.Hash = truncateHex(got)
	if len(measurements) == 0 {
		c.Detail = "no published measurement configured"
		return c
	}
	for _, want := range measurements {
		if strings.EqualFold(strings.TrimSpace(want), got) {
			c.OK = true
			c.Detail = "measurement matches the published value"
			return c
		}
	}
	c.Detail = "measurement is not in the published list"
	return c
}

func gateCheckBinding(att *sevsnp.Attestation, signingPub, sealPub, nonce []byte) Check {
	c := Check{ID: "gate_key_binding", Label: "Signing and seal keys bound to hardware"}
	if att == nil || att.Report == nil {
		c.Detail = "missing attestation report"
		return c
	}
	want := GateReportDataV2(signingPub, sealPub, nonce)
	c.Hash = truncateHex(hex.EncodeToString(want[:]))
	if len(att.Report.ReportData) != 64 {
		c.Detail = "report_data is not 64 bytes"
		return c
	}
	for i := range want {
		if att.Report.ReportData[i] != want[i] {
			c.Detail = "report_data does not bind signing_pubkey, seal_pubkey and nonce"
			return c
		}
	}
	c.OK = true
	c.Detail = "both public keys and the nonce are bound into the hardware report"
	return c
}
