package vault

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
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

// EnsurePublicTLSKey creates the public TLS key inside the chip store once.
func (v *Vault) EnsurePublicTLSKey() error {
	if _, err := v.publicTLSKey(); err != nil {
		return err
	}
	return nil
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
