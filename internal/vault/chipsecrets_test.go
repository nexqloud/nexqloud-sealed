package vault

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func TestChipSecretsBornAndWrapped(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	cs, err := v.EnsureChipSecrets([]string{"vault.das-dev.dcptunnel.net"})
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if cs.GateCAWrappedKey == "" || cs.GateCACertPEM == "" || cs.TLSWrappedKey == "" || cs.TLSCSRPEM == "" {
		t.Fatalf("missing chip secrets: %+v", cs)
	}
	if strings.Contains(cs.GateCAWrappedKey, "PRIVATE KEY") || strings.Contains(cs.TLSWrappedKey, "PRIVATE KEY") {
		t.Fatal("wrapped key contains plaintext PEM")
	}
	// Public CA cert parses.
	blk, _ := pem.Decode([]byte(cs.GateCACertPEM))
	if blk == nil {
		t.Fatal("gate CA cert is not PEM")
	}
	if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	// CSR carries the hostname.
	csrBlk, _ := pem.Decode([]byte(cs.TLSCSRPEM))
	if csrBlk == nil {
		t.Fatal("TLS CSR is not PEM")
	}
	csr, err := x509.ParseCertificateRequest(csrBlk.Bytes)
	if err != nil || len(csr.DNSNames) != 1 || csr.DNSNames[0] != "vault.das-dev.dcptunnel.net" {
		t.Fatalf("CSR names: %v err=%v", csr, err)
	}

	// Gate CA keypair is usable and stays the same on a second Ensure call.
	cert1, key1, err := v.GateCAKeyPair()
	if err != nil || len(cert1) == 0 || len(key1) == 0 {
		t.Fatalf("CA keypair: %v", err)
	}
	_, _ = v.EnsureChipSecrets([]string{"vault.das-dev.dcptunnel.net"})
	cert2, _, _ := v.GateCAKeyPair()
	if string(cert1) != string(cert2) {
		t.Fatal("second Ensure rotated the gate CA")
	}
}

func TestImportChipSecretsRestoresAndRejectsOtherChip(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	cs, err := v.EnsureChipSecrets([]string{"vault.das-dev.dcptunnel.net"})
	if err != nil {
		t.Fatal(err)
	}
	caCert1, _, _ := v.GateCAKeyPair()

	v2, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := v2.ImportChipSecrets(cs); err != nil {
		t.Fatalf("import into fresh vault: %v", err)
	}
	caCert2, _, err := v2.GateCAKeyPair()
	if err != nil || string(caCert1) != string(caCert2) {
		t.Fatalf("restored CA differs: %v", err)
	}

	// A wrapped key does not open under a different chip wrap key.
	bad := v2
	bad.chipWrapKey = make([]byte, 32)
	bad.chipWrapKey[0] = 1
	if err := bad.ImportChipSecrets(cs); err == nil {
		t.Fatal("other chip unwrapped the gate CA key")
	}
}
