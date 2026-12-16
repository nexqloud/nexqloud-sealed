//go:build !(js && wasm)

package enclave

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"

	"github.com/google/go-sev-guest/client"
	"github.com/google/go-sev-guest/proto/sevsnp"
)

func Key() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, pub, err
}

func RequestReport(pub ed25519.PublicKey, nonce []byte) (*sevsnp.Attestation, error) {
	if err := WarmCertificateCache(pub); err != nil {
		return nil, err
	}

	att, err := requestHardwareReport(pub, nonce)
	if err != nil {
		return nil, err
	}
	if err := AttachCertificateChain(att); err != nil {
		return att, err
	}
	return att, nil
}

func requestHardwareReport(pub ed25519.PublicKey, nonce []byte) (*sevsnp.Attestation, error) {
	hash := sha512.Sum512(append(append([]byte{}, pub...), nonce...))
	var reportData [64]byte
	copy(reportData[:], hash[:])

	qp, err := client.GetQuoteProvider()
	if err != nil {
		return nil, err
	}
	return client.GetQuoteProto(qp, reportData)
}

func KeyHash(pub ed25519.PublicKey, nonce []byte) [64]byte {
	return sha512.Sum512(append(append([]byte{}, pub...), nonce...))
}

// AttestReportDataV2 is the report_data binding for /attest: it covers both the
// signing key and the encryption (seal) key the browser encrypts to, plus the
// caller's nonce, with a domain separator.
func AttestReportDataV2(signPub ed25519.PublicKey, sealPub, nonce []byte) [64]byte {
	h := sha512.New()
	h.Write([]byte("sealedbox-attest/2"))
	h.Write(signPub)
	h.Write(sealPub)
	h.Write(nonce)
	var out [64]byte
	copy(out[:], h.Sum(nil))
	return out
}

// RequestAttestReport builds a hardware report whose report_data binds the
// signing key, the seal key and the caller-chosen nonce.
func RequestAttestReport(signPub ed25519.PublicKey, sealPub, nonce []byte) (*sevsnp.Attestation, error) {
	if err := WarmCertificateCache(signPub); err != nil {
		return nil, err
	}
	reportData := AttestReportDataV2(signPub, sealPub, nonce)
	qp, err := client.GetQuoteProvider()
	if err != nil {
		return nil, err
	}
	att, err := client.GetQuoteProto(qp, reportData)
	if err != nil {
		return nil, err
	}
	if err := AttachCertificateChain(att); err != nil {
		return att, err
	}
	return att, nil
}
