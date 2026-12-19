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
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"nexqloud-sealed/internal/derive/material"
	"nexqloud-sealed/internal/derive/state"
	"nexqloud-sealed/internal/devmode"
	"nexqloud-sealed/internal/enclave"
	"nexqloud-sealed/internal/receipt"
)

// Box identifies one sealed key: its id and the account/service it unlocks.
type Box struct {
	KeyID     string
	AccountID string
	Service   string
}

// SwapResult is the forwarded response plus the signed receipt for the swap.
type SwapResult struct {
	Status       int
	Headers      map[string]string
	Body         []byte
	Receipt      SwapReceipt
	ReceiptError string
}

// Vault is the gate's enclave half. It holds the customer-sealed keys and, on an
// allowed call, decrypts the real key inside the TEE, injects it, forwards over
// TLS, and signs a receipt. It never sees a plaintext key over HTTP.
// buildReleaseText is set at build time (-ldflags -X ...). Handoff refuses
// lower release numbers; the same release is allowed only with the same measurement.
var buildReleaseText = "0"

func currentBuildRelease() uint64 {
	n, _ := strconv.ParseUint(strings.TrimSpace(buildReleaseText), 10, 64)
	return n
}

type Vault struct {
	signPriv       ed25519.PrivateKey
	signPub        ed25519.PublicKey
	sealPriv       *ecdh.PrivateKey
	chipWrapKey    []byte
	measurementHex string

	httpClient *http.Client

	ingestMu     sync.Mutex
	ingestURL    string
	ingestToken  string
	ingestClient *http.Client

	store          Store
	strictEnvelope bool

	approvalMu    sync.Mutex
	actionMu      sync.Mutex
	standinMu     sync.Mutex
	gateKeyMu     sync.Mutex
	publicTLSMu   sync.Mutex
	handoffNonces *handoffChallenges

	bootNonce     []byte
	bootAttest    json.RawMessage
	bootCertChain receipt.CertificateChain
	bootID        string
	seqMu         sync.Mutex
	seq           map[string]uint64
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

	chip, err := material.Chip()
	if err != nil {
		return nil, err
	}

	bootNonce := make([]byte, 32)
	if _, err := rand.Read(bootNonce); err != nil {
		return nil, err
	}
	var measurement []byte
	bootAttest := json.RawMessage("{}")
	var bootCertChain receipt.CertificateChain
	if !devmode.Enabled() {
		att, err := enclave.RequestReport(signPub, bootNonce)
		if err != nil {
			return nil, fmt.Errorf("attest bind measurement: %w", err)
		}
		if att == nil || att.Report == nil || len(att.Report.Measurement) == 0 {
			return nil, fmt.Errorf("attest bind measurement missing")
		}
		measurement = att.Report.Measurement
		if attJSON, merr := receipt.MarshalAttestation(att); merr == nil {
			bootAttest = attJSON
			bootCertChain = receipt.EncodeCertificateChain(att.CertificateChain)
		}
	}
	attestBind := material.AttestBindFromMeasurement(measurement)
	chipWrapKey, err := deriveSeedWrapKey(chip, attestBind)
	if err != nil {
		return nil, err
	}

	// seal_pubkey only receives new envelopes: no stored box depends on it, so
	// a fresh key per process/release is safe.
	sealPriv, err := NewSealKey()
	if err != nil {
		return nil, err
	}

	rawStore, err := openStore()
	if err != nil {
		return nil, err
	}
	secured, err := newSecureStore(rawStore, chipWrapKey)
	if err != nil {
		return nil, err
	}
	store := Store(secured)

	measurementHex := "dev"
	if len(measurement) > 0 {
		measurementHex = hex.EncodeToString(measurement)
	}

	bootID := make([]byte, 8)
	if _, err := rand.Read(bootID); err != nil {
		return nil, err
	}
	return &Vault{
		signPriv:       signPriv,
		signPub:        signPub,
		sealPriv:       sealPriv,
		chipWrapKey:    chipWrapKey,
		measurementHex: measurementHex,
		bootNonce:      bootNonce,
		bootAttest:     bootAttest,
		bootCertChain:  bootCertChain,
		bootID:         hex.EncodeToString(bootID),
		seq:            map[string]uint64{},
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			// A provider redirect must never carry the injected key to another
			// host: return the 3xx to the caller instead of following it.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		ingestClient:   &http.Client{Timeout: 8 * time.Second},
		store:          store,
		strictEnvelope: devmode.CompiledOut(),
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

// SetBuildReleaseForTest overrides the embedded release number in tests.
func SetBuildReleaseForTest(n uint64) (prev uint64) {
	prev = currentBuildRelease()
	buildReleaseText = strconv.FormatUint(n, 10)
	return prev
}

func (v *Vault) Freeze() {
	if s, ok := v.store.(*secureStore); ok {
		s.Freeze()
	}
}

func (v *Vault) Unfreeze() {
	if s, ok := v.store.(*secureStore); ok {
		s.Unfreeze()
	}
}

func (v *Vault) Frozen() bool {
	if s, ok := v.store.(*secureStore); ok {
		return s.Frozen()
	}
	return false
}

// SealKey stores the customer's envelope as-is, keyed by account and service.
// The envelope is already ciphertext sealed to this vault's public key; only the
// vault's private half opens it, and the vault decrypts it only on a swap.
func (v *Vault) SealKey(accountID, service string, envelope []byte) (string, error) {
	return v.SealKeyWithID(accountID, service, envelope, "")
}

// SealKeyWithID stores the sealed envelope under an explicit key id when given
// (so the control plane's re-provisioning is idempotent), else a new one.
func (v *Vault) SealKeyWithID(accountID, service string, envelope []byte, keyID string) (string, error) {
	keyID, _, _, err := v.SealKeyLocked(accountID, service, envelope, keyID)
	return keyID, err
}

// SealKeyLocked accepts a browser envelope once, re-locks its payload under the
// account's chip-wrapped seed, and returns the locked box plus the wrapped seed
// so the control plane can store them and re-push them after a vault restart.
func (v *Vault) SealKeyLocked(accountID, service string, envelope []byte, keyID string) (string, string, string, error) {
	payload, err := UnwrapKeyPayload(v.sealPriv, envelope)
	if err != nil {
		return "", "", "", err
	}
	if payload.AccountID != accountID {
		return "", "", "", fmt.Errorf("vault: envelope account does not match")
	}
	if !hostAllowed(payload.Hosts, service) {
		return "", "", "", fmt.Errorf("vault: service %q is not in the envelope's hosts", service)
	}
	if keyID == "" && payload.KeyID != "" {
		keyID = payload.KeyID
	}
	if keyID == "" {
		keyID, err = newID("key_")
		if err != nil {
			return "", "", "", err
		}
	}
	if !strings.HasPrefix(keyID, "key_") || len(keyID) < 8 {
		return "", "", "", fmt.Errorf("vault: invalid key id")
	}
	if payload.KeyID != "" && payload.KeyID != keyID {
		return "", "", "", fmt.Errorf("vault: envelope key id does not match")
	}
	if payload.Service != "" && !strings.EqualFold(payload.Service, service) {
		return "", "", "", fmt.Errorf("vault: envelope service does not match")
	}
	payload.KeyID = keyID
	payload.Service = service
	serviceName, err := normalizeServiceName(payload.ServiceName)
	if err != nil {
		return "", "", "", err
	}
	payload.ServiceName = serviceName
	if existing, err := v.GetBox(accountID, service); err == nil && existing.KeyID == keyID && existing.Locked {
		if existing.ServiceName != serviceName {
			return "", "", "", fmt.Errorf("vault: sealed key service name does not match the sealed envelope")
		}
		nameEntries, nerr := v.serviceNameEntries(context.Background(), accountID, keyID, serviceName)
		if nerr != nil {
			return "", "", "", nerr
		}
		e, eerr := boxIDEntry(accountID, service, existing)
		if eerr != nil {
			return "", "", "", eerr
		}
		entries := []Entry{e}
		entries = append(entries, nameEntries...)
		if perr := v.store.PutBatch(context.Background(), entries); perr != nil {
			return "", "", "", perr
		}
		return keyID, existing.LockedBox, existing.WrappedSeed, nil
	}
	seed, wrappedSeed, err := v.loadOrCreateSeed(accountID)
	if err != nil {
		return "", "", "", err
	}
	defer state.Zeroize(seed)
	boxKey := deriveBoxKey(seed, accountID, service)
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return "", "", "", err
	}
	if v.strictEnvelope {
		if v.HasPasskeys(accountID) {
			if payload.KeyApproval == nil || payload.KeyID == "" {
				return "", "", "", errors.New("vault: a new key on an account with passkeys needs a passkey approval")
			}
			ch, cerr := newKeyChallenge(accountID, payload.KeyID, service, serviceName, payload.Hosts, payload.Rules)
			if cerr != nil {
				return "", "", "", cerr
			}
			if aerr := v.verifyAssertion(accountID, ch, *payload.KeyApproval); aerr != nil {
				return "", "", "", fmt.Errorf("vault: new key approval: %w", aerr)
			}
		}
		if strings.TrimSpace(payload.Rules) == "" {
			return "", "", "", errors.New("vault: the first rules must be sealed in the envelope")
		}
	}
	if strings.TrimSpace(payload.Rules) != "" {
		if _, perr := ParseRules([]byte(payload.Rules)); perr != nil {
			return "", "", "", fmt.Errorf("vault: sealed rules: %w", perr)
		}
	}
	pinEntries, err := v.pinPasskeysFromEnvelope(accountID, payload.Passkeys, payload.RecoveryHash)
	if err != nil {
		return "", "", "", err
	}
	locked := base64.StdEncoding.EncodeToString(state.Seal(boxKey, plaintext))
	rec := boxRecord{KeyID: keyID, ServiceName: serviceName, Locked: true, LockedBox: locked, WrappedSeed: base64.StdEncoding.EncodeToString(wrappedSeed)}
	raw, err := json.Marshal(rec)
	if err != nil {
		return "", "", "", err
	}
	idEntry, err := boxIDEntry(accountID, service, rec)
	if err != nil {
		return "", "", "", err
	}
	nameEntries, err := v.serviceNameEntries(context.Background(), accountID, keyID, serviceName)
	if err != nil {
		return "", "", "", err
	}
	entries := append(pinEntries,
		Entry{Key: boxStoreKey(accountID, service), Value: raw},
		idEntry,
		Entry{Key: keyOwnerKey(keyID), Value: []byte(accountID)},
	)
	entries = append(entries, nameEntries...)
	if e, ok, err := v.gatedHostEntry(context.Background(), service); err != nil {
		return "", "", "", err
	} else if ok {
		entries = append(entries, e)
	}
	if strings.TrimSpace(payload.Rules) != "" {
		entries = append(entries,
			Entry{Key: rulesStoreKey(keyID), Value: []byte(payload.Rules)},
			Entry{Key: "rulever:" + keyID, Value: mustJSON(ruleVersionRecord{Version: 0, Rule: payload.Rules})})
	}
	if err := v.store.PutBatch(context.Background(), entries); err != nil {
		return "", "", "", err
	}
	return keyID, locked, rec.WrappedSeed, nil
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func keyOwnerKey(keyID string) string { return "keyowner:" + keyID }

// KeyOwner returns the account a gate key id belongs to.
func (v *Vault) KeyOwner(keyID string) (string, error) {
	raw, err := v.store.Get(contextBg(), keyOwnerKey(keyID))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// ImportLockedBox restores a box the control plane stored (no envelope needed).
// It returns the box key id and the stored wrapped seed record: when this vault
// already holds the account seed that record is returned as-is and the carried
// wrapped seed may be stale; a carried seed is only opened and planted when the
// account has no stored seed yet.
func (v *Vault) ImportLockedBox(accountID, service, keyID, lockedBox, wrappedSeed string) (string, string, error) {
	if accountID == "" || service == "" || keyID == "" || lockedBox == "" || wrappedSeed == "" {
		return "", "", fmt.Errorf("vault: locked box import needs account, service, key_id, locked_box and wrapped_seed")
	}
	// The identity inside the encrypted box is the source of truth: never take
	// the owner or key id from the import request.
	var seed []byte
	var stored string
	plant := false
	storedRaw, gerr := v.store.Get(context.Background(), seedStoreKey(accountID))
	if gerr == nil && len(storedRaw) > 0 {
		stored = string(storedRaw)
		dec := storedRaw
		if b, derr := base64.StdEncoding.DecodeString(stored); derr == nil {
			dec = b
		}
		var err error
		seed, err = state.Open(v.chipWrapKey, dec)
		if err != nil {
			return "", "", fmt.Errorf("vault: stored account seed does not open under this chip")
		}
		defer state.Zeroize(seed)
	} else if gerr != nil && !errors.Is(gerr, ErrNotFound) {
		return "", "", gerr
	}
	if seed == nil {
		seedRaw, err := base64.StdEncoding.DecodeString(wrappedSeed)
		if err != nil {
			return "", "", fmt.Errorf("vault: corrupt wrapped seed")
		}
		seed, err = state.Open(v.chipWrapKey, seedRaw)
		if err != nil {
			return "", "", fmt.Errorf("vault: wrapped seed does not open under this chip")
		}
		defer state.Zeroize(seed)
		stored = wrappedSeed
		plant = true
	}
	lockedRaw, err := base64.StdEncoding.DecodeString(lockedBox)
	if err != nil {
		return "", "", fmt.Errorf("vault: corrupt locked box")
	}
	plain, err := state.Open(deriveBoxKey(seed, accountID, service), lockedRaw)
	if err != nil {
		return "", "", fmt.Errorf("vault: locked box does not open for %s/%s", accountID, service)
	}
	var payload SealedKeyPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return "", "", fmt.Errorf("vault: locked box payload: %w", err)
	}
	if payload.AccountID != accountID || !strings.EqualFold(payload.Service, service) || payload.KeyID != keyID {
		return "", "", fmt.Errorf("vault: locked box identity does not match the import request")
	}
	serviceName, err := normalizeServiceName(payload.ServiceName)
	if err != nil {
		return "", "", err
	}
	nameEntries, err := v.serviceNameEntries(context.Background(), accountID, keyID, serviceName)
	if err != nil {
		return "", "", err
	}
	rec := boxRecord{KeyID: keyID, ServiceName: serviceName, Locked: true, LockedBox: lockedBox, WrappedSeed: stored}
	raw, err := json.Marshal(rec)
	if err != nil {
		return "", "", err
	}
	idEntry, err := boxIDEntry(accountID, service, rec)
	if err != nil {
		return "", "", err
	}
	entries := []Entry{
		{Key: boxStoreKey(accountID, service), Value: raw},
		idEntry,
		{Key: keyOwnerKey(keyID), Value: []byte(payload.AccountID)},
	}
	entries = append(entries, nameEntries...)
	if plant {
		entries = append(entries, Entry{Key: seedStoreKey(accountID), Value: []byte(stored)})
	}
	if e, ok, err := v.gatedHostEntry(context.Background(), service); err != nil {
		return "", "", err
	} else if ok {
		entries = append(entries, e)
	}
	if strings.TrimSpace(payload.Rules) != "" {
		_, rerr := v.store.Get(context.Background(), "rulever:"+keyID)
		switch {
		case errors.Is(rerr, ErrNotFound):
			entries = append(entries,
				Entry{Key: rulesStoreKey(keyID), Value: []byte(payload.Rules)},
				Entry{Key: "rulever:" + keyID, Value: mustJSON(ruleVersionRecord{Version: 0, Rule: payload.Rules})})
		case rerr != nil:
			return "", "", rerr
		}
	}
	if err := v.store.PutBatch(context.Background(), entries); err != nil {
		return "", "", err
	}
	return keyID, stored, nil
}

// GetBox returns the stored box record for an account/service pair.
func (v *Vault) GetBox(accountID, service string) (boxRecord, error) {
	raw, err := v.store.Get(context.Background(), boxStoreKey(accountID, service))
	if err != nil {
		return boxRecord{}, err
	}
	var rec boxRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return boxRecord{}, err
	}
	return rec, nil
}

// GetBoxByKeyID returns the stored box for a key id and the host it was sealed
// for. The host comes from the vault's own record, never from a caller.
func (v *Vault) GetBoxByKeyID(accountID, keyID string) (boxRecord, string, error) {
	if accountID == "" || keyID == "" {
		return boxRecord{}, "", ErrNotFound
	}
	raw, err := v.store.Get(context.Background(), boxIDStoreKey(accountID, keyID))
	if err != nil {
		return boxRecord{}, "", err
	}
	var rec boxIDRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return boxRecord{}, "", err
	}
	if rec.KeyID != keyID || rec.Service == "" {
		return boxRecord{}, "", fmt.Errorf("vault: key id record is incomplete")
	}
	return rec.boxRecord, rec.Service, nil
}

// Swap decrypts the key for one allowed call, injects it as a bearer token,
// forwards over TLS, and signs a receipt. It is addressed by account and service
// (what the gate's door knows), not by the key id. The box is fetched from the
// outside store on every call, so the vault holds no key material between calls.
func (v *Vault) Swap(ctx context.Context, accountID, service, method, targetHost, path string, headers map[string]string, body []byte, ruleSetHash string, agentID ...string) (SwapResult, error) {
	raw, err := v.store.Get(ctx, boxStoreKey(accountID, service))
	if err != nil {
		return SwapResult{}, fmt.Errorf("vault: no sealed key for service %q", service)
	}
	var rec boxRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return SwapResult{}, fmt.Errorf("vault: corrupt key box: %w", err)
	}
	return v.swapBox(ctx, accountID, service, rec, method, targetHost, path, headers, body, ruleSetHash, firstAgent(agentID))
}

// SwapByKeyID swaps for one sealed key addressed by its key id, so two secrets
// for the same host each use their own key. The host comes from the vault's own
// key-id record, never from the caller.
func (v *Vault) SwapByKeyID(ctx context.Context, accountID, keyID, method, targetHost, path string, headers map[string]string, body []byte, ruleSetHash string, agentID ...string) (SwapResult, error) {
	rec, host, err := v.GetBoxByKeyID(accountID, keyID)
	if err != nil {
		return SwapResult{}, fmt.Errorf("vault: no sealed key for key id %q", keyID)
	}
	if !strings.EqualFold(host, targetHost) {
		return SwapResult{}, fmt.Errorf("vault: key id %q is sealed for another host", keyID)
	}
	return v.swapBox(ctx, accountID, host, rec, method, targetHost, path, headers, body, ruleSetHash, firstAgent(agentID))
}

func firstAgent(agentID []string) string {
	if len(agentID) > 0 {
		return agentID[0]
	}
	return ""
}

func (v *Vault) swapBox(ctx context.Context, accountID, service string, rec boxRecord, method, targetHost, path string, headers map[string]string, body []byte, ruleSetHash, agent string) (SwapResult, error) {
	box := Box{KeyID: rec.KeyID, AccountID: accountID, Service: service}

	var payload SealedKeyPayload
	if rec.Locked {
		wrappedRaw, err := v.store.Get(ctx, seedStoreKey(accountID))
		if err == nil && len(wrappedRaw) > 0 {
			if dec, derr := base64.StdEncoding.DecodeString(string(wrappedRaw)); derr == nil {
				wrappedRaw = dec
			}
		} else {
			if rec.WrappedSeed == "" {
				return SwapResult{}, fmt.Errorf("vault: no wrapped seed for account")
			}
			b, derr := base64.StdEncoding.DecodeString(rec.WrappedSeed)
			if derr != nil {
				return SwapResult{}, fmt.Errorf("vault: corrupt wrapped seed")
			}
			wrappedRaw = b
		}
		seed, err := state.Open(v.chipWrapKey, wrappedRaw)
		if err != nil {
			return SwapResult{}, fmt.Errorf("vault: open account seed: %w", err)
		}
		defer state.Zeroize(seed)
		locked, err := base64.StdEncoding.DecodeString(rec.LockedBox)
		if err != nil {
			return SwapResult{}, fmt.Errorf("vault: corrupt locked box: %w", err)
		}
		plaintext, err := state.Open(deriveBoxKey(seed, accountID, service), locked)
		if err != nil {
			return SwapResult{}, fmt.Errorf("vault: open locked box: %w", err)
		}
		if err := json.Unmarshal(plaintext, &payload); err != nil {
			return SwapResult{}, fmt.Errorf("vault: corrupt locked box payload: %w", err)
		}
	} else {
		envelope, err := base64.StdEncoding.DecodeString(rec.Ciphertext)
		if err != nil {
			return SwapResult{}, fmt.Errorf("vault: corrupt key box: %w", err)
		}
		payload, err = UnwrapKeyPayload(v.sealPriv, envelope)
		if err != nil {
			return SwapResult{}, fmt.Errorf("open customer envelope: %w", err)
		}
	}
	if payload.AccountID != accountID {
		return SwapResult{}, fmt.Errorf("vault: envelope is bound to another account")
	}
	if payload.KeyID != box.KeyID || !strings.EqualFold(payload.Service, service) {
		return SwapResult{}, fmt.Errorf("vault: box identity does not match its sealed payload")
	}
	if !hostAllowed(payload.Hosts, targetHost) {
		return SwapResult{}, fmt.Errorf("vault: host %q is not in the sealed key's hosts", targetHost)
	}
	realKey := []byte(payload.Key)
	defer state.Zeroize(realKey)

	upstreamURL, err := buildUpstreamURL(targetHost, path)
	if err != nil {
		return SwapResult{}, fmt.Errorf("vault: unsafe upstream target: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, upstreamURL, bytes.NewReader(body))
	if err != nil {
		return SwapResult{}, err
	}
	for k, val := range headers {
		req.Header.Set(k, val)
	}
	if err := applyAuth(req, payload.Auth, realKey); err != nil {
		return SwapResult{}, err
	}

	// Never follow a provider redirect with the injected key: return the 3xx
	// answer to the caller instead.
	client := *v.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, err := client.Do(req)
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

	rcpt, err := v.signReceipt(box, method, targetHost, path, resp.StatusCode, ruleSetHash, agent)
	if err != nil {
		// The upstream call already happened: return its answer and flag the
		// missing receipt instead of a 502 that invites a duplicate charge.
		return SwapResult{Status: resp.StatusCode, Headers: respHeaders, Body: respBody, ReceiptError: err.Error()}, nil
	}

	return SwapResult{Status: resp.StatusCode, Headers: respHeaders, Body: respBody, Receipt: rcpt}, nil
}

// Attestation is the /attest payload: the SEV-SNP report and certificate chain,
// plus the public keys a customer needs to seal and later verify receipts.
// Attestation returns the gate's proof for the caller's nonce: a hardware
// report whose report_data binds sha512("sealedbox-attest/2" ‖ signing_pubkey
// ‖ seal_pubkey ‖ nonce), so the browser can verify both keys it trusts.
func (v *Vault) Attestation(nonce []byte) (map[string]any, error) {
	if len(nonce) != 32 {
		return nil, fmt.Errorf("attestation nonce must be 32 bytes")
	}

	out := map[string]any{
		"dev":            devmode.Enabled(),
		"seal_pubkey":    v.SealPublicKey(),
		"signing_pubkey": v.SigningPublicKey(),
		"measurement":    v.measurementHex,
		"nonce":          hex.EncodeToString(nonce),
	}

	att, err := enclave.RequestAttestReport(v.signPub, v.sealPriv.PublicKey().Bytes(), nonce)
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
	KeyID       string `json:"key_id"`
	ServiceName string `json:"service_name,omitempty"`
	Ciphertext  string `json:"ciphertext,omitempty"` // legacy v2 envelope at rest
	Locked      bool   `json:"locked,omitempty"`
	LockedBox   string `json:"locked_box,omitempty"`
	WrappedSeed string `json:"wrapped_seed,omitempty"`
}

// boxIDRecord indexes a sealed key by credential id and keeps the host the key
// is sealed for.
type boxIDRecord struct {
	boxRecord
	Service string `json:"service"`
}

func boxIDEntry(accountID, service string, rec boxRecord) (Entry, error) {
	raw, err := json.Marshal(boxIDRecord{boxRecord: rec, Service: service})
	if err != nil {
		return Entry{}, err
	}
	return Entry{Key: boxIDStoreKey(accountID, rec.KeyID), Value: raw}, nil
}

func boxStoreKey(accountID, service string) string {
	return "box:" + accountID + "\x00" + service
}

func boxIDStoreKey(accountID, keyID string) string {
	return "boxid:" + accountID + "\x00" + keyID
}

func rulesStoreKey(accountID string) string {
	return "rules:" + accountID
}

// gatedHostsKey holds the set of service hostnames that have a sealed key;
// the SOCKS listener uses it to tell gated hosts (TLS ended here, rules
// enforced) from ordinary internet hosts (passed through untouched).
const gatedHostsKey = "gated:hosts"

// IsGatedHost reports whether host has a sealed key in this gate.
func (v *Vault) IsGatedHost(ctx context.Context, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	raw, err := v.store.Get(ctx, gatedHostsKey)
	if err != nil {
		return false
	}
	var set map[string]bool
	if json.Unmarshal(raw, &set) != nil {
		return false
	}
	return set[host]
}

func (v *Vault) gatedHostEntry(ctx context.Context, host string) (Entry, bool, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return Entry{}, false, nil
	}
	set := map[string]bool{}
	if raw, err := v.store.Get(ctx, gatedHostsKey); err == nil {
		_ = json.Unmarshal(raw, &set)
	}
	if set[host] {
		return Entry{}, false, nil
	}
	set[host] = true
	b, err := json.Marshal(set)
	if err != nil {
		return Entry{}, false, err
	}
	return Entry{Key: gatedHostsKey, Value: b}, true, nil
}

func (v *Vault) recordGatedHost(ctx context.Context, host string) error {
	e, ok, err := v.gatedHostEntry(ctx, host)
	if err != nil || !ok {
		return err
	}
	return v.store.Put(ctx, e.Key, e.Value)
}

func standinStoreKey(fingerprint string) string {
	return "standin:" + fingerprint
}

func standinFingerprint(standin string) string {
	sum := sha256.Sum256([]byte(standin))
	return hex.EncodeToString(sum[:])
}

// SetRule stores the account's active rule set (YAML). Rule text is not a
// secret, so it is stored as-is; only the key is sealed.
func (v *Vault) SetRule(ctx context.Context, accountID string, ruleYAML []byte) error {
	owner := accountID
	if o, err := v.KeyOwner(accountID); err == nil && o != "" {
		owner = o
	}
	_, existing := v.store.Get(ctx, rulesStoreKey(accountID))
	if existing == nil && v.HasPasskeys(owner) && !rulesAreRestrictive(ruleYAML) {
		return errSignedRuleRequired
	}
	return v.store.Put(ctx, rulesStoreKey(accountID), ruleYAML)
}

func RulesAreRestrictive(ruleYAML []byte) bool { return rulesAreRestrictive(ruleYAML) }

// SetPausedRule stores an unsigned restrictive rule (pause) without touching
// the signed rule version.
func (v *Vault) SetPausedRule(ctx context.Context, ruleID string, rule []byte) error {
	if !rulesAreRestrictive(rule) {
		return errors.New("vault: pause rule must be restrictive")
	}
	owner, err := v.KeyOwner(ruleID)
	if err != nil || owner == "" {
		return errors.New("vault: rule id has no sealed key")
	}
	if err := v.store.PutRestricting(ctx, []Entry{
		{Key: rulesStoreKey(ruleID), Value: rule},
		{Key: pauseMarkerKey(ruleID), Value: []byte("1")},
	}); err != nil {
		return err
	}
	return nil
}

func (v *Vault) DiskUsage() (used, capacity int64, full, failed, ok bool) {
	if s, isSecure := v.store.(*secureStore); isSecure {
		return s.diskUsage()
	}
	return 0, 0, false, false, false
}

func pauseMarkerKey(ruleID string) string { return "pausemarker:" + ruleID }

func (v *Vault) rulePaused(ruleID string) bool {
	key := pauseMarkerKey(ruleID)
	raw, err := v.store.Get(contextBg(), key)
	if err != nil {
		if secured, ok := v.store.(*secureStore); ok && secured.HasRecord(key) {
			return true // damaged pause marker: fail closed to paused
		}
		if errors.Is(err, ErrNotFound) {
			return false
		}
		return true
	}
	return string(raw) != "0"
}

func rulesAreRestrictive(ruleYAML []byte) bool {
	rs, err := ParseRules(ruleYAML)
	if err != nil || len(rs.Rules) == 0 {
		return false
	}
	for _, r := range rs.Rules {
		if r.Decision == DecisionAllow {
			return false
		}
	}
	return true
}

var errSignedRuleRequired = errors.New("vault: rule change requires a signed passkey assertion")

type ruleVersionRecord struct {
	Version int    `json:"version"`
	Rule    string `json:"rule"`
}

// RuleVersion returns the stored signed rule version and rule text for a rule id.
func (v *Vault) RuleVersion(ruleID string) (int, string) {
	raw, err := v.store.Get(contextBg(), "rulever:"+ruleID)
	if err != nil {
		return 0, ""
	}
	var rec ruleVersionRecord
	if json.Unmarshal(raw, &rec) != nil {
		return 0, ""
	}
	return rec.Version, rec.Rule
}

// SetSignedRule stores a passkey-signed rule set after verifying the assertion
// over (account, rule_id, rule, version). Re-pushing the same version and rule
// (a reconcile after restart) is accepted.
func (v *Vault) SetSignedRule(ctx context.Context, accountID, ruleID, rule string, version int, assertion Assertion) error {
	owner, err := v.KeyOwner(ruleID)
	if err != nil || owner == "" {
		return errors.New("vault: rule id has no sealed key")
	}
	if owner != accountID {
		return errors.New("vault: rule id belongs to another account")
	}
	if !v.HasPasskeys(owner) {
		return errors.New("vault: account has no passkey to sign a rule change")
	}
	curVer, curRule := v.RuleVersion(ruleID)
	if version == curVer && rule == curRule {
		if v.rulePaused(ruleID) {
			return errors.New("vault: resuming a paused secret requires a new passkey-signed rule version")
		}
		// Same signed rule re-pushed (reconcile after restart): make sure the
		// stored rule body matches even if a restrictive pause rule replaced it.
		return v.store.Put(ctx, rulesStoreKey(ruleID), []byte(rule))
	}
	if version <= curVer {
		return fmt.Errorf("vault: rule version %d is not newer than %d", version, curVer)
	}
	if err := v.VerifySignedRule(owner, ruleID, rule, version, assertion); err != nil {
		return err
	}
	entries := []Entry{
		{Key: rulesStoreKey(ruleID), Value: []byte(rule)},
	}
	b, err := json.Marshal(ruleVersionRecord{Version: version, Rule: rule})
	if err != nil {
		return err
	}
	entries = append(entries, Entry{Key: "rulever:" + ruleID, Value: b})
	if v.rulePaused(ruleID) {
		entries = append(entries, Entry{Key: pauseMarkerKey(ruleID), Value: []byte("0")})
	}
	return v.store.PutBatch(ctx, entries)
}

// GetRule loads the account's active rule set.
func (v *Vault) GetRule(ctx context.Context, accountID string) ([]byte, error) {
	return v.store.Get(ctx, rulesStoreKey(accountID))
}

// StandinRecord is what a stand-in (gate) key resolves to inside the gate: the
// account whose sealed key it may use, and the rule set that governs its calls.
type StandinRecord struct {
	AccountID string `json:"account_id"`
	RuleID    string `json:"rule_id"`
	// AgentID is who is calling (a SealedBox agent name); empty for legacy stand-ins.
	AgentID string `json:"agent_id,omitempty"`
}

var ErrStandinRetired = errors.New("vault: stand-in key retired")

func forgottenStandinKey(fingerprint string) string { return "forgotten:standin:" + fingerprint }

func (v *Vault) standinRetired(ctx context.Context, fingerprint string) (bool, error) {
	if _, err := v.store.Get(ctx, forgottenStandinKey(fingerprint)); err == nil {
		return true, nil
	} else if !errors.Is(err, ErrNotFound) {
		return false, err
	}
	return false, nil
}

// StandinKey is one stand-in entry in a replace call.
type StandinKey struct {
	Key     string `json:"key"`
	AgentID string `json:"agent_id,omitempty"`
}

// ReplaceStandins registers the given stand-ins for a rule id and retires every
// other stand-in of the same account and rule id, with a tombstone for each
// removed one, in a single batch.
func (v *Vault) ReplaceStandins(ctx context.Context, accountID, ruleID string, keys []StandinKey) error {
	v.standinMu.Lock()
	defer v.standinMu.Unlock()
	if accountID == "" {
		return errors.New("vault: account id is required")
	}
	if ruleID == "" {
		ruleID = accountID
	}
	if len(keys) == 0 {
		return errors.New("vault: at least one stand-in key is required")
	}
	if v.HasPasskeys(accountID) {
		if owner, err := v.KeyOwner(ruleID); err != nil || owner != accountID {
			return errors.New("vault: stand-in rule id has no sealed key for this account")
		}
	}
	keep := map[string]bool{}
	var entries []Entry
	for _, sk := range keys {
		if sk.Key == "" {
			return errors.New("vault: stand-in key is required")
		}
		fp := standinFingerprint(sk.Key)
		if keep[fp] {
			continue
		}
		retired, err := v.standinRetired(ctx, fp)
		if err != nil {
			return err
		}
		if retired {
			return ErrStandinRetired
		}
		raw, err := json.Marshal(StandinRecord{AccountID: accountID, RuleID: ruleID, AgentID: sk.AgentID})
		if err != nil {
			return err
		}
		entries = append(entries, Entry{Key: standinStoreKey(fp), Value: raw})
		keep[fp] = true
	}
	lister, ok := v.store.(interface{ ListKeys() []string })
	if !ok {
		return errors.New("vault: stand-in replace needs the state manifest")
	}
	for _, key := range lister.ListKeys() {
		fp, isStandin := strings.CutPrefix(key, "standin:")
		if !isStandin || keep[fp] {
			continue
		}
		raw, err := v.store.Get(ctx, key)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return err
		}
		rec := StandinRecord{AccountID: string(raw), RuleID: string(raw)}
		var parsed StandinRecord
		if json.Unmarshal(raw, &parsed) == nil && parsed.AccountID != "" {
			rec = parsed
			if rec.RuleID == "" {
				rec.RuleID = rec.AccountID
			}
		}
		if rec.AccountID != accountID || rec.RuleID != ruleID {
			continue
		}
		entries = append(entries,
			Entry{Key: standinStoreKey(fp), Delete: true},
			Entry{Key: forgottenStandinKey(fp), Value: []byte("1")})
	}
	return v.store.PutBatch(ctx, entries)
}

// LookupStandin resolves a stand-in (gate) key to its record inside the gate.
// Only the fingerprint of the key is stored, so the store never holds the key
// itself. Legacy records store the account id as plain text.
func (v *Vault) LookupStandin(ctx context.Context, standin string) (StandinRecord, error) {
	fp := standinFingerprint(standin)
	retired, rerr := v.standinRetired(ctx, fp)
	if rerr != nil {
		return StandinRecord{}, rerr
	}
	if retired {
		return StandinRecord{}, ErrStandinRetired
	}
	raw, err := v.store.Get(ctx, standinStoreKey(fp))
	if err != nil {
		return StandinRecord{}, err
	}
	var rec StandinRecord
	if json.Unmarshal(raw, &rec) == nil && rec.AccountID != "" {
		if rec.RuleID == "" {
			rec.RuleID = rec.AccountID
		}
		return rec, nil
	}
	account := string(raw)
	return StandinRecord{AccountID: account, RuleID: account}, nil
}

// RegisterStandin records a stand-in key's fingerprint -> (account, rule set, agent).
// RuleID defaults to the account, which is how pre-secret rule sets were keyed.
func (v *Vault) RegisterStandin(ctx context.Context, standin, accountID, ruleID string, agentID ...string) error {
	v.standinMu.Lock()
	defer v.standinMu.Unlock()
	if ruleID == "" {
		ruleID = accountID
	}
	fp := standinFingerprint(standin)
	retired, rerr := v.standinRetired(ctx, fp)
	if rerr != nil {
		return rerr
	}
	if retired {
		return ErrStandinRetired
	}
	if v.HasPasskeys(accountID) {
		if owner, err := v.KeyOwner(ruleID); err != nil || owner != accountID {
			return errors.New("vault: stand-in rule id has no sealed key for this account")
		}
	}
	agent := ""
	if len(agentID) > 0 {
		agent = agentID[0]
	}
	raw, err := json.Marshal(StandinRecord{AccountID: accountID, RuleID: ruleID, AgentID: agent})
	if err != nil {
		return err
	}
	return v.store.Put(ctx, standinStoreKey(fp), raw)
}

func blockedKey(accountID, agentID string) string {
	return "blocked:" + accountID + "\x00" + agentID
}

// SetAgentBlocked records whether an agent's calls are refused at the door.
func (v *Vault) SetAgentBlocked(ctx context.Context, accountID, agentID string, blocked bool) error {
	val := "0"
	if blocked {
		val = "1"
	}
	e := Entry{Key: blockedKey(accountID, agentID), Value: []byte(val)}
	if blocked {
		return v.store.PutRestricting(ctx, []Entry{e})
	}
	return v.store.PutBatch(ctx, []Entry{e})
}

// AgentBlocked reports whether the agent is blocked for this account.
func (v *Vault) AgentBlocked(ctx context.Context, accountID, agentID string) bool {
	if accountID == "" || agentID == "" {
		return false
	}
	key := blockedKey(accountID, agentID)
	raw, err := v.store.Get(ctx, key)
	if err != nil {
		if secured, ok := v.store.(*secureStore); ok && secured.HasRecord(key) {
			return true // deleted/damaged under the manifest: fail closed
		}
		if errors.Is(err, ErrNotFound) {
			return false // never blocked
		}
		return true // any other read error: fail closed
	}
	return string(raw) != "0"
}

func newID(prefix string) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}
