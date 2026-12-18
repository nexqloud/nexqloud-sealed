package vault

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"nexqloud-sealed/internal/derive/state"
)

const (
	gateSecretPublicKey  = "gatepublic:key"
	gateSecretPublicCert = "gatepublic:cert"
)

// PublicHost is the public gate host setting, e.g. gate.sealedbox.nexqloud.io.
func PublicHost() string {
	return strings.ToLower(strings.TrimSpace(os.Getenv("NEXQLOUD_GATE_PUBLIC_HOST")))
}

func publicNames(host string) []string {
	return []string{host, "*." + host}
}

// EnsurePublicTLSKey creates the public TLS key inside the chip store once.
func (v *Vault) EnsurePublicTLSKey() error {
	if _, err := v.publicTLSKey(); err != nil {
		return err
	}
	return nil
}

// PublicTLSCSR returns a PEM signing request for exactly the public host and
// its wildcard.
func (v *Vault) PublicTLSCSR() ([]byte, error) {
	host := PublicHost()
	if host == "" {
		return nil, errors.New("public host is not configured")
	}
	key, err := v.publicTLSKey()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: host},
		DNSNames: publicNames(host),
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// SetPublicTLSCert installs a signed chain for the public names after checking
// that its leaf belongs to the chip key and covers both names.
func (v *Vault) SetPublicTLSCert(chainPEM string) error {
	host := PublicHost()
	if host == "" {
		return errors.New("public host is not configured")
	}
	leaf, err := leafCertificate([]byte(chainPEM))
	if err != nil {
		return err
	}
	key, err := v.publicTLSKey()
	if err != nil {
		return err
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return errors.New("certificate public key is not the chip key")
	}
	if err := leaf.VerifyHostname(host); err != nil {
		return fmt.Errorf("certificate does not cover %s", host)
	}
	if err := leaf.VerifyHostname("wildcard." + host); err != nil {
		return fmt.Errorf("certificate does not cover *.%s", host)
	}
	return v.store.Put(contextBg(), gateSecretPublicCert, []byte(chainPEM))
}

// PublicTLSCertKeyPair returns the installed public chain and chip key. An
// empty cert means no chain has been installed yet.
func (v *Vault) PublicTLSCertKeyPair() (certPEM, keyPEM []byte, err error) {
	certPEM, err = v.store.Get(contextBg(), gateSecretPublicCert)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	key, err := v.publicTLSKey()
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

// PublicListenerTLSConfig serves whatever chain is installed right now, so a
// new chain is picked up without a restart. With no chain, the handshake has
// no certificate and fails.
func (v *Vault) PublicListenerTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			certPEM, keyPEM, err := v.PublicTLSCertKeyPair()
			if err != nil {
				return nil, err
			}
			if len(certPEM) == 0 {
				return nil, nil
			}
			cert, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				return nil, err
			}
			return &cert, nil
		},
	}
}

func (v *Vault) publicTLSKey() (*ecdsa.PrivateKey, error) {
	v.publicTLSMu.Lock()
	defer v.publicTLSMu.Unlock()
	wrapKey, err := deriveGateSecretWrapKey(v.chipWrapKey)
	if err != nil {
		return nil, err
	}
	raw, err := v.store.Get(contextBg(), gateSecretPublicKey)
	if err == nil {
		wrapped, derr := base64.StdEncoding.DecodeString(string(raw))
		if derr != nil {
			return nil, derr
		}
		plain, oerr := state.Open(wrapKey, wrapped)
		if oerr != nil {
			return nil, oerr
		}
		parsed, perr := x509.ParsePKCS8PrivateKey(plain)
		if perr != nil {
			return nil, perr
		}
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("public tls key is not ECDSA")
		}
		return key, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	wrapped := base64.StdEncoding.EncodeToString(state.Seal(wrapKey, der))
	if err := v.store.Put(contextBg(), gateSecretPublicKey, []byte(wrapped)); err != nil {
		return nil, err
	}
	return key, nil
}

func leafCertificate(chainPEM []byte) (*x509.Certificate, error) {
	rest := chainPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("no certificate in chain")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		return cert, nil
	}
}
