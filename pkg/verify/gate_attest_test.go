package verify

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/google/go-sev-guest/proto/sevsnp"
)

func TestGateAttestRejectsDevReport(t *testing.T) {
	res := VerifyGateAttestation([]byte(`{"report":{},"seal_pubkey":"00","signing_pubkey":"00"}`), hex.EncodeToString(make([]byte, 32)), VerifyOpts{})
	if res.OverallOK || res.Error == "" {
		t.Fatalf("dev/empty report must fail: %+v", res)
	}
}

func TestGateAttestBindingCheck(t *testing.T) {
	sign := []byte("01234567890123456789012345678901")
	seal := []byte{4, 1, 2, 3}
	nonce := make([]byte, 32)
	want := GateReportDataV2(sign, seal, nonce)
	att := &sevsnp.Attestation{Report: &sevsnp.Report{ReportData: want[:], Measurement: []byte("measurement-bytes")}}
	if c := gateCheckBinding(att, sign, seal, nonce); !c.OK {
		t.Fatalf("binding should pass: %+v", c)
	}
	badSeal := []byte{4, 9, 9, 9}
	if c := gateCheckBinding(att, sign, badSeal, nonce); c.OK {
		t.Fatal("swapped seal key must fail the binding")
	}
	badNonce := make([]byte, 32)
	badNonce[0] = 1
	if c := gateCheckBinding(att, sign, seal, badNonce); c.OK {
		t.Fatal("different nonce must fail the binding")
	}
}

func TestGateAttestMeasurementAndDebug(t *testing.T) {
	meas := []byte{1, 2, 3, 4}
	att := &sevsnp.Attestation{Report: &sevsnp.Report{Measurement: meas}}
	if c := gateCheckMeasurement(att, []string{"0000"}); c.OK {
		t.Fatal("unpublished measurement must fail")
	}
	if c := gateCheckMeasurement(att, []string{hex.EncodeToString(meas)}); !c.OK {
		t.Fatalf("published measurement should pass: %+v", c)
	}
	att.Report.Policy = 1 << 19
	if c := gateCheckDebugOff(att); c.OK {
		t.Fatal("debug-enabled guest must fail")
	}
	att.Report.Policy = 0
	if c := gateCheckDebugOff(att); !c.OK {
		t.Fatalf("debug-off guest should pass: %+v", c)
	}
}

func TestGateAttestJSONParsesReportFields(t *testing.T) {
	nonce := make([]byte, 32)
	sign := []byte("01234567890123456789012345678901")
	seal := []byte{4, 1, 2, 3}
	rd := GateReportDataV2(sign, seal, nonce)
	doc := map[string]any{
		"report": map[string]any{
			"report": map[string]any{
				"reportData":  base64.StdEncoding.EncodeToString(rd[:]),
				"measurement": base64.StdEncoding.EncodeToString([]byte("meas")),
			},
		},
		"cert_chain":     map[string]any{"vcek": ""},
		"signing_pubkey": hex.EncodeToString(sign),
		"seal_pubkey":    hex.EncodeToString(seal),
		"nonce":          hex.EncodeToString(nonce),
		"measurement":    "plain-json-must-be-ignored",
		"dev":            false,
	}
	raw, _ := json.Marshal(doc)
	res := VerifyGateAttestation(raw, hex.EncodeToString(nonce), VerifyOpts{Measurements: []string{hex.EncodeToString([]byte("meas"))}})
	if res.Error != "" {
		t.Fatalf("verify error: %s", res.Error)
	}
	byID := map[string]Check{}
	for _, c := range res.Checks {
		byID[c.ID] = c
	}
	if !byID["gate_key_binding"].OK {
		t.Fatalf("binding check failed: %+v", byID["gate_key_binding"])
	}
	if !byID["gate_measurement"].OK {
		t.Fatalf("measurement check failed: %+v", byID["gate_measurement"])
	}
	if byID["gate_hardware_genuine"].OK {
		t.Fatal("missing/empty VCEK chain must fail hardware check")
	}
	if res.OverallOK {
		t.Fatal("overall must fail when the hardware chain is not genuine")
	}
}
