package verify

// The hardware chain check, shared by the native and the wasm build.
//
// It deliberately does not go through go-sev-guest's SnpAttestation. That helper resolves
// the product line from the report's CPUID FMS, and for a chip whose FMS it does not know —
// Siena reports family 19h model 0xa0, which this repo maps to the Genoa product line — the
// only way to satisfy the library was to rewrite the FMS field. That field sits inside the
// report's signed region, so rewriting it invalidated the signature of an otherwise good
// receipt: the native verifier rejected receipts the browser verifier accepted.
//
// Verifying the report exactly as received is the only defensible behaviour — the bytes the
// processor signed are the bytes that get checked — and it is what both builds now do.

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/proto/sevsnp"

	"nexqloud-sealed/internal/receipt"
)

// VerifyHardwareChain chains the VCEK to the AMD root of trust, then checks the report
// signature over the report as signed. `roots` carries the ASK/ARK for the report's product
// line; without them there is no root of trust to chain to and the check fails rather than
// passing on trust.
func VerifyHardwareChain(att *sevsnp.Attestation, chain receipt.CertificateChain, roots HardwareRoots) Result {
	if att == nil || att.Report == nil {
		return fail("missing-attestation")
	}

	protoChain, err := receipt.DecodeCertificateChain(chain)
	if err != nil {
		return fail("cert-chain-decode: " + err.Error())
	}

	vcek, err := parseCert(protoChain.VcekCert)
	if err != nil {
		return fail("vcek-parse: " + err.Error())
	}

	if len(roots.ASK) == 0 || len(roots.ARK) == 0 {
		line := roots.ProductLine
		if line == "" {
			line = "the report's product line"
		}
		return fail("hardware-chain: no AMD ASK/ARK roots for " + line)
	}

	askRoot, err := parseCert(roots.ASK)
	if err != nil {
		return fail("ask-root-parse: " + err.Error())
	}
	arkRoot, err := parseCert(roots.ARK)
	if err != nil {
		return fail("ark-root-parse: " + err.Error())
	}

	// The chain may arrive with its own ASK; the bundle's ASK is the fallback.
	intermediates := x509.NewCertPool()
	if len(protoChain.AskCert) > 0 {
		askIntermediate, err := parseCert(protoChain.AskCert)
		if err != nil {
			return fail("ask-intermediate-parse: " + err.Error())
		}
		intermediates.AddCert(askIntermediate)
	} else {
		intermediates.AddCert(askRoot)
	}

	rootPool := x509.NewCertPool()
	rootPool.AddCert(arkRoot)

	if _, err := vcek.Verify(x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: intermediates,
		CurrentTime:   time.Now(),
	}); err != nil {
		return fail("hardware-chain: " + err.Error())
	}

	if err := verifyReportSignature(att.Report, vcek); err != nil {
		return fail("hardware-chain: " + err.Error())
	}

	return ok()
}

func parseCert(der []byte) (*x509.Certificate, error) {
	raw := der
	if block, _ := pem.Decode(der); block != nil {
		raw = block.Bytes
	}
	return x509.ParseCertificate(raw)
}

func verifyReportSignature(report *sevsnp.Report, vcek *x509.Certificate) error {
	raw, err := abi.ReportToAbiBytes(report)
	if err != nil {
		return fmt.Errorf("could not interpret report: %w", err)
	}
	if err := abi.ValidateReportFormat(raw); err != nil {
		return fmt.Errorf("attestation report format error: %w", err)
	}
	der, err := abi.ReportToSignatureDER(raw)
	if err != nil {
		return fmt.Errorf("could not interpret report signature: %w", err)
	}
	if abi.SignatureAlgo(raw) == abi.SignEcdsaP384Sha384 {
		if err := vcek.CheckSignature(x509.ECDSAWithSHA384, abi.SignedComponent(raw), der); err != nil {
			return fmt.Errorf("report signature verification error: %w", err)
		}
		return nil
	}
	return fmt.Errorf("unknown SignatureAlgo: %d", abi.SignatureAlgo(raw))
}
