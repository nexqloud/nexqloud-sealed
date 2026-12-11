package vault

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"nexqloud-sealed/internal/derive/kdf"
	"nexqloud-sealed/internal/derive/material"
	"nexqloud-sealed/internal/derive/state"
	"nexqloud-sealed/internal/devmode"
	"nexqloud-sealed/internal/enclave"
	"nexqloud-sealed/internal/receipt"
)

// Box is one sealed real key: the plaintext is re-sealed under the account's
// derived key, so what sits in memory is ciphertext, never the key itself.
type Box struct {
	KeyID     string
	AccountID string
	Service   string
	Cipher    []byte
}

// SwapResult is the forwarded response plus the signed receipt for the swap.
type SwapResult struct {
	Status  int
	Headers map[string]string
	Body    []byte
	Receipt SwapReceipt
}

// Vault is the gate's enclave half. It holds the customer-sealed keys and, on an
// allowed call, decrypts the real key inside the TEE, injects it, forwards over
// TLS, and signs a receipt. It never sees a plaintext key over HTTP.
type Vault struct {
	signPriv ed25519.PrivateKey
	signPub  ed25519.PublicKey
	sealPriv *ecdh.PrivateKey

	seed           []byte
	chip           []byte
	attestBind     []byte
	measurementHex string

	httpClient *http.Client

	store Store
}

// New builds the vault, deriving its per-account seal material from the four
// parts (operator seed, chip secret, customer claim, measurement bind). In dev
// mode the chip and seed fall back to deterministic values so the vault runs on
// a machine without SEV-SNP.
func New() (*Vault, error) {
	signPriv, signPub, err := enclave.Key()
	if err != nil {
		return nil, err
	}
	if err := enclave.WarmCertificateCache(signPub); err != nil && !devmode.Enabled() {
		return nil, fmt.Errorf("warm certificate cache: %w", err)
	}

	seed, err := material.Seed()
	if err != nil {
		return nil, err
	}
	chip, err := material.Chip()
	if err != nil {
		return nil, err
	}

	var measurement []byte
	if !devmode.Enabled() {
		att, err := enclave.RequestReport(signPub, make([]byte, 32))
		if err != nil {
			return nil, fmt.Errorf("attest bind measurement: %w", err)
		}
		if att == nil || att.Report == nil || len(att.Report.Measurement) == 0 {
			return nil, fmt.Errorf("attest bind measurement missing")
		}
		measurement = att.Report.Measurement
	}
	attestBind := material.AttestBindFromMeasurement(measurement)

	sealPriv, err := NewSealKey()
	if err != nil {
		return nil, err
	}

	store, err := openStore()
	if err != nil {
		return nil, err
	}

	measurementHex := "dev"
	if len(measurement) > 0 {
		measurementHex = hex.EncodeToString(measurement)
	}

	return &Vault{
		signPriv:       signPriv,
		signPub:        signPub,
		sealPriv:       sealPriv,
		seed:           seed,
		chip:           chip,
		attestBind:     attestBind,
		measurementHex: measurementHex,
		httpClient:     &http.Client{Timeout: 30 * time.Second},
		store:          store,
	}, nil
}

// SealPublicKey is the hex ECDH public key a customer seals to.
func (v *Vault) SealPublicKey() string {
	return hex.EncodeToString(v.sealPriv.PublicKey().Bytes())
}

// SigningPublicKey is the hex ed25519 key that signs receipts, bound into the
// attestation report.
func (v *Vault) SigningPublicKey() string {
	return hex.EncodeToString(v.signPub)
}

func (v *Vault) Measurement() string {
	return v.measurementHex
}

// dek derives the per-account seal key. The customer-held piece of the four-part
// key is folded into the claim hash for the POC: a single enclave serves every
// account, so that piece is not multi-party yet.
func (v *Vault) dek(accountID string) ([]byte, error) {
	claim := claimHash(accountID)
	return kdf.DeriveDEK(v.seed, v.chip, claim, v.attestBind, accountID, material.KeyVersion)
}

func claimHash(accountID string) []byte {
	sum := sha256.Sum256([]byte("sealed-vault-claim/1|" + accountID))
	return sum[:]
}

// SealKey opens the customer's envelope, re-seals the real key under the
// account's derived key, and writes the box to the outside store. The plaintext
// key is zeroized; only ciphertext (and the opaque key id) is stored.
func (v *Vault) SealKey(accountID, service string, envelope []byte) (string, error) {
	realKey, err := UnwrapKey(v.sealPriv, envelope)
	if err != nil {
		return "", fmt.Errorf("open customer envelope: %w", err)
	}

	dek, err := v.dek(accountID)
	if err != nil {
		state.Zeroize(realKey)
		return "", err
	}
	cipher := state.Seal(dek, realKey)
	state.Zeroize(realKey)

	keyID, err := newID("key_")
	if err != nil {
		return "", err
	}

	rec, err := json.Marshal(boxRecord{KeyID: keyID, Ciphertext: base64.StdEncoding.EncodeToString(cipher)})
	if err != nil {
		return "", err
	}
	if err := v.store.Put(context.Background(), boxStoreKey(accountID, service), rec); err != nil {
		return "", err
	}
	return keyID, nil
}

// Swap decrypts the key for one allowed call, injects it as a bearer token,
// forwards over TLS, and signs a receipt. It is addressed by account and service
// (what the gate's door knows), not by the key id. The box is fetched from the
// outside store on every call, so the vault holds no key material between calls.
func (v *Vault) Swap(ctx context.Context, accountID, service, method, targetHost, path string, headers map[string]string, body []byte, ruleSetHash string) (SwapResult, error) {
	raw, err := v.store.Get(ctx, boxStoreKey(accountID, service))
	if err != nil {
		return SwapResult{}, fmt.Errorf("vault: no sealed key for service %q", service)
	}
	var rec boxRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return SwapResult{}, fmt.Errorf("vault: corrupt key box: %w", err)
	}
	cipher, err := base64.StdEncoding.DecodeString(rec.Ciphertext)
	if err != nil {
		return SwapResult{}, fmt.Errorf("vault: corrupt key box: %w", err)
	}
	box := Box{KeyID: rec.KeyID, AccountID: accountID, Service: service, Cipher: cipher}

	dek, err := v.dek(box.AccountID)
	if err != nil {
		return SwapResult{}, err
	}
	realKey, err := state.Open(dek, box.Cipher)
	if err != nil {
		return SwapResult{}, fmt.Errorf("open key box: %w", err)
	}
	defer state.Zeroize(realKey)

	req, err := http.NewRequestWithContext(ctx, method, "https://"+targetHost+path, bytes.NewReader(body))
	if err != nil {
		return SwapResult{}, err
	}
	for k, val := range headers {
		req.Header.Set(k, val)
	}
	req.Header.Set("Authorization", "Bearer "+string(realKey))

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return SwapResult{}, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return SwapResult{}, err
	}

	respHeaders := map[string]string{}
	for k, vv := range resp.Header {
		if len(vv) > 0 {
			respHeaders[k] = vv[0]
		}
	}

	rcpt, err := v.signReceipt(box, method, targetHost, path, resp.StatusCode, ruleSetHash)
	if err != nil {
		return SwapResult{}, err
	}

	return SwapResult{Status: resp.StatusCode, Headers: respHeaders, Body: respBody, Receipt: rcpt}, nil
}

// Attestation is the /attest payload: the SEV-SNP report and certificate chain,
// plus the public keys a customer needs to seal and later verify receipts.
func (v *Vault) Attestation() (map[string]any, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	out := map[string]any{
		"dev":            devmode.Enabled(),
		"seal_pubkey":    v.SealPublicKey(),
		"signing_pubkey": v.SigningPublicKey(),
		"measurement":    v.measurementHex,
		"nonce":          hex.EncodeToString(nonce),
	}

	att, err := enclave.RequestReport(v.signPub, nonce)
	if err != nil {
		if !devmode.Enabled() {
			return nil, err
		}
		out["report"] = json.RawMessage("{}")
		out["cert_chain"] = receipt.CertificateChain{}
		return out, nil
	}
	attJSON, err := receipt.MarshalAttestation(att)
	if err != nil {
		return nil, err
	}
	out["report"] = attJSON
	out["cert_chain"] = receipt.EncodeCertificateChain(att.CertificateChain)
	return out, nil
}

// boxRecord is what lives in the store for one sealed key: the opaque key id
// (receipt metadata) and the ciphertext. The ciphertext is the account-keyed
// sealed blob, never the plaintext key.
type boxRecord struct {
	KeyID      string `json:"key_id"`
	Ciphertext string `json:"ciphertext"`
}

func boxStoreKey(accountID, service string) string {
	return "box:" + accountID + "\x00" + service
}

func rulesStoreKey(accountID string) string {
	return "rules:" + accountID
}

func standinStoreKey(fingerprint string) string {
	return "standin:" + fingerprint
}

func standinFingerprint(standin string) string {
	sum := sha256.Sum256([]byte(standin))
	return hex.EncodeToString(sum[:])
}

// SetRule seals the account's active rule set (YAML) under the account's
// derived key and writes it to the outside store — one more sealed blob per
// customer, no new key derivation.
func (v *Vault) SetRule(ctx context.Context, accountID string, ruleYAML []byte) error {
	dek, err := v.dek(accountID)
	if err != nil {
		return err
	}
	return v.store.Put(ctx, rulesStoreKey(accountID), state.Seal(dek, ruleYAML))
}

// GetRule loads and decrypts the account's active rule set.
func (v *Vault) GetRule(ctx context.Context, accountID string) ([]byte, error) {
	blob, err := v.store.Get(ctx, rulesStoreKey(accountID))
	if err != nil {
		return nil, err
	}
	dek, err := v.dek(accountID)
	if err != nil {
		return nil, err
	}
	return state.Open(dek, blob)
}

// LookupStandin resolves a stand-in (gate) key to its account inside the gate.
// Only the fingerprint of the key is stored, so the store never holds the key
// itself.
func (v *Vault) LookupStandin(ctx context.Context, standin string) (string, error) {
	account, err := v.store.Get(ctx, standinStoreKey(standinFingerprint(standin)))
	if err != nil {
		return "", err
	}
	return string(account), nil
}

// RegisterStandin records a stand-in key's fingerprint -> account mapping.
func (v *Vault) RegisterStandin(ctx context.Context, standin, accountID string) error {
	return v.store.Put(ctx, standinStoreKey(standinFingerprint(standin)), []byte(accountID))
}

func newID(prefix string) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}
