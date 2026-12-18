package vault

import (
	"bytes"
	"context"
	"crypto/rand"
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

	"nexqloud-sealed/pkg/verify"
)

// T6 handoff: a new (measured) vault proves its chip and an authorised release
// to the old vault; the old vault re-wraps every account seed and the gate
// secrets to the newcomer's attested seal_pubkey. The newcomer opens them with
// its receiving key and re-wraps under its own chip key. Customer keys are
// never opened by either side.

// HandoffRequest is what the newcomer sends to the old vault's claim endpoint.
type HandoffRequest struct {
	Nonce           string          `json:"nonce"`
	Attestation     json.RawMessage `json:"attestation"`
	ReleaseManifest string          `json:"release_manifest"`
	ReleaseBundle   json.RawMessage `json:"release_bundle"`
}

// HandoffResponse carries the re-wrapped material encrypted to the newcomer's
// seal_pubkey (only that chip instance can open it), plus the public certs.
type HandoffResponse struct {
	Seeds         map[string]string    `json:"seeds"`
	Passkeys      map[string][]Passkey `json:"passkeys,omitempty"`
	State         map[string]string    `json:"state,omitempty"`
	GateSecrets   map[string]string    `json:"gate_secrets"`
	GateCACertPEM string               `json:"gate_ca_cert_pem"`
	TLSCertPEM    string               `json:"tls_cert_pem"`
	TLSCSRPEM     string               `json:"tls_csr_pem"`
}

// Verification hooks (overridable in tests; defaults use the real verifiers).
var (
	handoffVerifyAttestation = verify.VerifyGateAttestation
	handoffVerifyRelease     = verify.VerifyCosignBlobBundle
	handoffRootsCatalog      func() (map[string]verify.HardwareRoots, error)
)

type handoffChallenges struct {
	mu   sync.Mutex
	used map[string]time.Time
}

func (h *handoffChallenges) issue() (string, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	n := hex.EncodeToString(nonce)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.used == nil {
		h.used = map[string]time.Time{}
	}
	now := time.Now()
	for k, exp := range h.used {
		if now.After(exp) {
			delete(h.used, k)
		}
	}
	h.used[n] = now.Add(10 * time.Minute)
	return n, nil
}

func (h *handoffChallenges) consume(nonce string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	exp, ok := h.used[nonce]
	if !ok || time.Now().After(exp) {
		return false
	}
	delete(h.used, nonce)
	return true
}

func (v *Vault) challenges() *handoffChallenges {
	if v.handoffNonces == nil {
		v.handoffNonces = &handoffChallenges{}
	}
	return v.handoffNonces
}

// IssueHandoffChallenge returns a one-time nonce for a newcomer's attestation.
func (v *Vault) IssueHandoffChallenge() (string, error) {
	return v.challenges().issue()
}

// PrepareHandoff verifies the newcomer's chip proof and signed release, then
// re-wraps every seed and gate secret to the newcomer's attested seal_pubkey.
func (v *Vault) PrepareHandoff(req HandoffRequest) (HandoffResponse, error) {
	if !v.challenges().consume(req.Nonce) {
		return HandoffResponse{}, errors.New("handoff: unknown or expired nonce")
	}
	if len(req.Attestation) == 0 || len(req.ReleaseBundle) == 0 || req.ReleaseManifest == "" {
		return HandoffResponse{}, errors.New("handoff: missing attestation or release proof")
	}

	// Release authorisation (R1): the manifest carries the measurement and is
	// signed by our CI workflow into the public log.
	if err := handoffVerifyRelease([]byte(req.ReleaseManifest), req.ReleaseBundle); err != nil {
		return HandoffResponse{}, fmt.Errorf("handoff: release not authorised: %w", err)
	}
	manifestMeas := manifestMeasurement(req.ReleaseManifest)
	if manifestMeas == "" {
		return HandoffResponse{}, errors.New("handoff: manifest has no measurement")
	}
	relStr := manifestField(req.ReleaseManifest, "release")
	if relStr == "" {
		return HandoffResponse{}, errors.New("handoff: manifest has no release number")
	}
	rel, perr := strconv.ParseUint(relStr, 10, 64)
	if perr != nil || rel == 0 {
		return HandoffResponse{}, errors.New("handoff: invalid release number")
	}
	cur := currentBuildRelease()
	if rel < cur || (rel == cur && manifestMeas != v.measurementHex) {
		return HandoffResponse{}, fmt.Errorf("handoff: release %d is not newer than %d", rel, cur)
	}

	var catalog map[string]verify.HardwareRoots
	loadRoots := handoffRootsCatalog
	if loadRoots == nil {
		loadRoots = verify.LoadHardwareRootsCatalog
	}
	var err error
	catalog, err = loadRoots()
	if err != nil {
		return HandoffResponse{}, fmt.Errorf("handoff: load hardware roots: %w", err)
	}
	res := handoffVerifyAttestation(req.Attestation, req.Nonce, verify.VerifyOpts{
		RootsCatalog: catalog,
		Measurements: []string{manifestMeas},
	})
	if !res.OverallOK {
		detail := res.Error
		if detail == "" {
			for _, c := range res.Checks {
				if !c.OK {
					detail += c.ID + ": " + c.Detail + "; "
				}
			}
		}
		return HandoffResponse{}, fmt.Errorf("handoff: newcomer attestation rejected: %s", strings.TrimSpace(detail))
	}

	var doc verify.GateAttestationDoc
	if err := json.Unmarshal(req.Attestation, &doc); err != nil {
		return HandoffResponse{}, fmt.Errorf("handoff: parse attestation doc: %w", err)
	}
	sealPub, err := ParseSealPublicKey(doc.SealPubkey)
	if err != nil {
		return HandoffResponse{}, fmt.Errorf("handoff: newcomer seal_pubkey: %w", err)
	}

	seeds, err := v.listAccountSeeds()
	if err != nil {
		return HandoffResponse{}, err
	}
	resp := HandoffResponse{
		Seeds:       map[string]string{},
		Passkeys:    map[string][]Passkey{},
		State:       map[string]string{},
		GateSecrets: map[string]string{},
	}
	for account, seed := range seeds {
		env, err := WrapKey(sealPub, seed)
		if err != nil {
			return HandoffResponse{}, err
		}
		resp.Seeds[account] = base64.StdEncoding.EncodeToString(env)
		if pks, err := v.loadPasskeys(account); err == nil && len(pks) > 0 {
			resp.Passkeys[account] = pks
		}
	}
	gateKeys, certs, err := v.rawGateSecrets()
	if err != nil {
		return HandoffResponse{}, err
	}
	for name, raw := range gateKeys {
		env, err := WrapKey(sealPub, raw)
		if err != nil {
			return HandoffResponse{}, err
		}
		resp.GateSecrets[name] = base64.StdEncoding.EncodeToString(env)
	}
	if sec, ok := v.store.(*secureStore); ok {
		for _, key := range sec.ListKeys() {
			if strings.HasPrefix(key, "seed:") || key == gateSecretCAKey || key == gateSecretTLSKey || key == gateSecretPublicKey {
				continue // re-wrapped separately under the newcomer's chip key
			}
			val, gerr := sec.Get(context.Background(), key)
			if gerr != nil {
				return HandoffResponse{}, fmt.Errorf("handoff: read %s: %w", key, gerr)
			}
			env, werr := WrapKey(sealPub, val)
			if werr != nil {
				return HandoffResponse{}, werr
			}
			resp.State[key] = base64.StdEncoding.EncodeToString(env)
		}
	}
	resp.GateCACertPEM = certs.GateCACertPEM
	resp.TLSCertPEM = certs.TLSCertPEM
	resp.TLSCSRPEM = certs.TLSCSRPEM
	v.Freeze()
	return resp, nil
}

func manifestMeasurement(manifest string) string { return manifestField(manifest, "measurement") }

func manifestField(manifest, name string) string {
	for _, line := range strings.Split(manifest, "\n") {
		if strings.HasPrefix(line, name+"=") {
			return strings.TrimSpace(strings.TrimPrefix(line, name+"="))
		}
	}
	return ""
}

// PullHandoff runs the newcomer side: ask the old vault for a nonce, prove this
// vault's chip + the signed release, open the handed-off seeds/gate secrets
// with this vault's receiving key and store them wrapped under its chip key.
func (v *Vault) PullHandoff(ctx context.Context, oldURL, controlToken, manifest string, releaseBundle []byte) error {
	oldURL = strings.TrimRight(oldURL, "/")
	client := &http.Client{Timeout: 30 * time.Second}
	call := func(method, path string, body any) ([]byte, error) {
		var rdr io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				return nil, err
			}
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, oldURL+path, rdr)
		if err != nil {
			return nil, err
		}
		req.Header.Set("X-Control-Token", controlToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("old vault %s: status %d: %s", path, resp.StatusCode, strings.TrimSpace(string(data)))
		}
		return data, nil
	}

	chRaw, err := call(http.MethodPost, "/v1/handoff/challenge", nil)
	if err != nil {
		return err
	}
	var ch struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(chRaw, &ch); err != nil || ch.Nonce == "" {
		return fmt.Errorf("handoff: bad challenge response")
	}
	nonce, err := hex.DecodeString(ch.Nonce)
	if err != nil || len(nonce) != 32 {
		return fmt.Errorf("handoff: bad nonce")
	}

	att, err := v.Attestation(nonce)
	if err != nil {
		return err
	}
	attJSON, err := json.Marshal(att)
	if err != nil {
		return err
	}
	claimResp, err := call(http.MethodPost, "/v1/handoff/claim", HandoffRequest{
		Nonce:           ch.Nonce,
		Attestation:     attJSON,
		ReleaseManifest: manifest,
		ReleaseBundle:   releaseBundle,
	})
	if err != nil {
		return err
	}
	var resp HandoffResponse
	if err := json.Unmarshal(claimResp, &resp); err != nil {
		return fmt.Errorf("handoff: parse response: %w", err)
	}

	for account, b64 := range resp.Seeds {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return fmt.Errorf("handoff: seed %s: %w", account, err)
		}
		seed, err := UnwrapKey(v.sealPriv, raw)
		if err != nil {
			return fmt.Errorf("handoff: open seed %s: %w", account, err)
		}
		if err := v.storeRawSeed(account, seed); err != nil {
			return err
		}
	}
	for account, pks := range resp.Passkeys {
		if len(pks) == 0 {
			continue
		}
		if err := v.savePasskeys(account, pks); err != nil {
			return fmt.Errorf("handoff: save passkeys %s: %w", account, err)
		}
	}
	gateKeys := map[string][]byte{}
	for name, b64 := range resp.GateSecrets {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return fmt.Errorf("handoff: gate secret %s: %w", name, err)
		}
		key, err := UnwrapKey(v.sealPriv, raw)
		if err != nil {
			return fmt.Errorf("handoff: open gate secret %s: %w", name, err)
		}
		gateKeys[name] = key
	}
	for key, b64 := range resp.State {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			return fmt.Errorf("handoff: state %s: %w", key, derr)
		}
		val, uerr := UnwrapKey(v.sealPriv, raw)
		if uerr != nil {
			return fmt.Errorf("handoff: open state %s: %w", key, uerr)
		}
		if fp, isStandin := strings.CutPrefix(key, "standin:"); isStandin {
			if _, tombstoned := resp.State[forgottenStandinKey(fp)]; tombstoned {
				continue
			}
			if _, terr := v.store.Get(ctx, forgottenStandinKey(fp)); terr == nil {
				continue
			}
		}
		if hash, isGateKey := strings.CutPrefix(key, "gatekey:"); isGateKey {
			if _, tombstoned := resp.State[forgottenGateKeyKey(hash)]; tombstoned {
				continue
			}
			if _, terr := v.store.Get(ctx, forgottenGateKeyKey(hash)); terr == nil {
				continue
			}
		}
		if perr := v.store.Put(ctx, key, val); perr != nil {
			return fmt.Errorf("handoff: store state %s: %w", key, perr)
		}
	}
	if err := v.importRawGateSecrets(gateKeys, ChipSecrets{
		GateCACertPEM: resp.GateCACertPEM,
		TLSCertPEM:    resp.TLSCertPEM,
		TLSCSRPEM:     resp.TLSCSRPEM,
	}); err != nil {
		return err
	}
	return nil
}
