package vault

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"nexqloud-sealed/internal/derive/state"
)

// Gate secrets (the gate CA key and the vault TLS key) are born inside the
// chip like the account seeds: random, created once, and stored only wrapped
// under a chip-derived key. The public cert / CSR is plaintext by nature.

const (
	gateSecretCAKey  = "gateca:key"
	gateSecretCACert = "gateca:cert"
	gateSecretTLSKey = "tls:key"
	gateSecretTLSCert = "tls:cert"
	gateSecretTLSCSR = "tls:csr"
)

// ChipSecrets is the wrapped-at-rest (and public-cert) view the control plane
// stores so a restarted vault gets its gate CA and TLS key back.
type ChipSecrets struct {
	GateCAWrappedKey string `json:"gate_ca_wrapped_key"`
	GateCACertPEM    string `json:"gate_ca_cert_pem"`
	TLSWrappedKey    string `json:"tls_wrapped_key"`
	TLSCertPEM       string `json:"tls_cert_pem"`
	TLSCSRPEM        string `json:"tls_csr_pem"`
}

func deriveGateSecretWrapKey(chipWrapKey []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, chipWrapKey, nil, "sealed-vault-gatesecret/1", 32)
}

// EnsureChipSecrets creates the gate CA and TLS key + CSR if the store has none
// and returns their wrapped/public forms.
func (v *Vault) EnsureChipSecrets(dnsNames []string) (ChipSecrets, error) {
	if _, err := v.gateCAKey(); err == nil {
		return v.ChipSecrets(), nil
	}
	wrapKey, err := deriveGateSecretWrapKey(v.chipWrapKey)
	if err != nil {
		return ChipSecrets{}, err
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return ChipSecrets{}, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "SealedBox Gate CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return ChipSecrets{}, err
	}
	caKeyDER, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		return ChipSecrets{}, err
	}
	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := v.store.Put(contextBg(), gateSecretCACert, caCertPEM); err != nil {
		return ChipSecrets{}, err
	}
	if err := v.store.Put(contextBg(), gateSecretCAKey, []byte(base64.StdEncoding.EncodeToString(state.Seal(wrapKey, caKeyDER)))); err != nil {
		return ChipSecrets{}, err
	}

	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return ChipSecrets{}, err
	}
	tlsKeyDER, err := x509.MarshalPKCS8PrivateKey(tlsKey)
	if err != nil {
		return ChipSecrets{}, err
	}
	csrTmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: firstOr(dnsNames, "sealed-vault")},
		DNSNames: dnsNames,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, tlsKey)
	if err != nil {
		return ChipSecrets{}, err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	if err := v.store.Put(contextBg(), gateSecretTLSKey, []byte(base64.StdEncoding.EncodeToString(state.Seal(wrapKey, tlsKeyDER)))); err != nil {
		return ChipSecrets{}, err
	}
	if err := v.store.Put(contextBg(), gateSecretTLSCSR, csrPEM); err != nil {
		return ChipSecrets{}, err
	}
	return v.ChipSecrets(), nil
}

func firstOr(list []string, def string) string {
	for _, s := range list {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return def
}

// ChipSecrets returns the current wrapped gate secrets and public certs/CSR.
func (v *Vault) ChipSecrets() ChipSecrets {
	get := func(key string) string {
		raw, err := v.store.Get(contextBg(), key)
		if err != nil {
			return ""
		}
		return string(raw)
	}
	return ChipSecrets{
		GateCAWrappedKey: get(gateSecretCAKey),
		GateCACertPEM:    get(gateSecretCACert),
		TLSWrappedKey:    get(gateSecretTLSKey),
		TLSCertPEM:       get(gateSecretTLSCert),
		TLSCSRPEM:        get(gateSecretTLSCSR),
	}
}

// ImportChipSecrets restores wrapped gate secrets (e.g. after a vault restart,
// pushed by the control plane). Wrapped keys are verified by opening them.
func (v *Vault) ImportChipSecrets(sec ChipSecrets) error {
	wrapKey, err := deriveGateSecretWrapKey(v.chipWrapKey)
	if err != nil {
		return err
	}
	putKey := func(storeKey, wrapped string) error {
		wrapped = strings.TrimSpace(wrapped)
		if wrapped == "" {
			return nil
		}
		raw, err := base64.StdEncoding.DecodeString(wrapped)
		if err != nil {
			return fmt.Errorf("wrapped key is not base64: %w", err)
		}
		if _, err := state.Open(wrapKey, raw); err != nil {
			return fmt.Errorf("wrapped key does not open under this chip: %w", err)
		}
		return v.store.Put(contextBg(), storeKey, []byte(wrapped))
	}
	if err := putKey(gateSecretCAKey, sec.GateCAWrappedKey); err != nil {
		return err
	}
	if err := putKey(gateSecretTLSKey, sec.TLSWrappedKey); err != nil {
		return err
	}
	putPEM := func(storeKey, pemStr string) error {
		if strings.TrimSpace(pemStr) == "" {
			return nil
		}
		return v.store.Put(contextBg(), storeKey, []byte(pemStr))
	}
	if err := putPEM(gateSecretCACert, sec.GateCACertPEM); err != nil {
		return err
	}
	if err := putPEM(gateSecretTLSCert, sec.TLSCertPEM); err != nil {
		return err
	}
	return putPEM(gateSecretTLSCSR, sec.TLSCSRPEM)
}

// SetTLSCert attaches a signed TLS certificate to the chip-held TLS key.
func (v *Vault) SetTLSCert(certPEM string) error {
	if strings.TrimSpace(certPEM) == "" {
		return errors.New("empty tls certificate")
	}
	return v.store.Put(contextBg(), gateSecretTLSCert, []byte(certPEM))
}

func (v *Vault) gateCAKey() (*ecdsa.PrivateKey, error) {
	wrapKey, err := deriveGateSecretWrapKey(v.chipWrapKey)
	if err != nil {
		return nil, err
	}
	raw, err := v.store.Get(contextBg(), gateSecretCAKey)
	if err != nil {
		return nil, err
	}
	wrapped, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil {
		return nil, err
	}
	der, err := state.Open(wrapKey, wrapped)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("gate CA key is not ECDSA")
	}
	return ec, nil
}

// GateCAKeyPair returns the gate CA cert and key PEMs from the chip store.
func (v *Vault) GateCAKeyPair() (certPEM, keyPEM []byte, err error) {
	key, err := v.gateCAKey()
	if err != nil {
		return nil, nil, err
	}
	certPEM, err = v.store.Get(contextBg(), gateSecretCACert)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return certPEM, keyPEM, nil
}

// TLSKeyPair returns the chip-held TLS private key (if any) and the signed cert
// (if one has been attached). A nil/empty cert means the caller serves plain
// HTTP or waits for signing.
func (v *Vault) TLSKeyPair() (certPEM, keyPEM []byte, err error) {
	wrapKey, err := deriveGateSecretWrapKey(v.chipWrapKey)
	if err != nil {
		return nil, nil, err
	}
	raw, err := v.store.Get(contextBg(), gateSecretTLSKey)
	if err != nil {
		return nil, nil, err
	}
	wrapped, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil {
		return nil, nil, err
	}
	der, err := state.Open(wrapKey, wrapped)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPEM, err = v.store.Get(contextBg(), gateSecretTLSCert)
	if err != nil {
		return nil, keyPEM, nil
	}
	return certPEM, keyPEM, nil
}

// rawGateSecrets returns the unwrapped CA and TLS private keys for handoff, plus
// the public certs/CSR.
func (v *Vault) rawGateSecrets() (map[string][]byte, ChipSecrets, error) {
	wrapKey, err := deriveGateSecretWrapKey(v.chipWrapKey)
	if err != nil {
		return nil, ChipSecrets{}, err
	}
	out := map[string][]byte{}
	open := func(storeKey string) ([]byte, error) {
		raw, err := v.store.Get(contextBg(), storeKey)
		if err != nil {
			return nil, nil // absent is fine
		}
		wrapped, err := base64.StdEncoding.DecodeString(string(raw))
		if err != nil {
			return nil, err
		}
		return state.Open(wrapKey, wrapped)
	}
	if caKey, err := open(gateSecretCAKey); err != nil {
		return nil, ChipSecrets{}, err
	} else if len(caKey) > 0 {
		out["gateca"] = caKey
	}
	if tlsKey, err := open(gateSecretTLSKey); err != nil {
		return nil, ChipSecrets{}, err
	} else if len(tlsKey) > 0 {
		out["tls"] = tlsKey
	}
	return out, v.ChipSecrets(), nil
}

// importRawGateSecrets stores raw CA/TLS keys handed off from an old vault,
// wrapped under this vault's chip key.
func (v *Vault) importRawGateSecrets(keys map[string][]byte, certs ChipSecrets) error {
	wrapKey, err := deriveGateSecretWrapKey(v.chipWrapKey)
	if err != nil {
		return err
	}
	put := func(storeKey string, raw []byte) error {
		if len(raw) == 0 {
			return nil
		}
		return v.store.Put(contextBg(), storeKey, []byte(base64.StdEncoding.EncodeToString(state.Seal(wrapKey, raw))))
	}
	if raw := keys["gateca"]; len(raw) > 0 {
		if err := put(gateSecretCAKey, raw); err != nil {
			return err
		}
	}
	if raw := keys["tls"]; len(raw) > 0 {
		if err := put(gateSecretTLSKey, raw); err != nil {
			return err
		}
	}
	return v.ImportChipSecrets(ChipSecrets{
		GateCACertPEM: certs.GateCACertPEM,
		TLSCertPEM:    certs.TLSCertPEM,
		TLSCSRPEM:     certs.TLSCSRPEM,
	})
}
