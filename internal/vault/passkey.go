package vault

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"strings"
	"time"

	"nexqloud-sealed/internal/derive/state"
)

// Passkeys are the customer's WebAuthn credentials. The first one rides inside
// the customer's first sealed envelope and is pinned with the account seed;
// every later change (rules, approving a hold, un-pausing/unblocking, adding a
// passkey) must carry a WebAuthn assertion from an existing passkey, verified
// here inside the chip.

type Passkey struct {
	ID        string `json:"id"`         // credential id (base64url)
	PublicKey string `json:"public_key"` // base64 (raw P-256 point, SPKI DER, or ed25519 raw)
	SignCount uint32 `json:"sign_count"`
	Label     string `json:"label,omitempty"`
}

type Assertion struct {
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
}

func passkeyStoreKey(accountID string) string { return "passkeys:" + accountID }

func derivePasskeyKey(seed []byte, accountID string) []byte {
	return deriveBoxKey(seed, accountID, "--passkeys--")
}

func decodeB64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return nil, errors.New("invalid base64")
}

func parsePasskeyPublicKey(s string) (any, error) {
	raw, err := decodeB64Flexible(s)
	if err != nil {
		return nil, err
	}
	if len(raw) == 32 {
		return ed25519.PublicKey(raw), nil
	}
	if len(raw) == 65 && raw[0] == 4 {
		x, y := new(big.Int).SetBytes(raw[1:33]), new(big.Int).SetBytes(raw[33:])
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
		if !pub.Curve.IsOnCurve(x, y) {
			return nil, errors.New("public key is not on P-256")
		}
		return pub, nil
	}
	if k, err := x509.ParsePKIXPublicKey(raw); err == nil {
		return k, nil
	}
	return nil, errors.New("unsupported passkey public key")
}

func (v *Vault) loadPasskeys(accountID string) ([]Passkey, error) {
	raw, err := v.store.Get(contextBg(), passkeyStoreKey(accountID))
	if err != nil {
		return nil, nil
	}
	wrapped, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil {
		return nil, err
	}
	seed, _, err := v.loadOrCreateSeed(accountID)
	if err != nil {
		return nil, err
	}
	defer state.Zeroize(seed)
	plaintext, err := state.Open(derivePasskeyKey(seed, accountID), wrapped)
	if err != nil {
		return nil, err
	}
	var list []Passkey
	if err := json.Unmarshal(plaintext, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (v *Vault) passkeyEntry(accountID string, list []Passkey) (Entry, error) {
	seed, _, err := v.loadOrCreateSeed(accountID)
	if err != nil {
		return Entry{}, err
	}
	defer state.Zeroize(seed)
	plaintext, err := json.Marshal(list)
	if err != nil {
		return Entry{}, err
	}
	wrapped := state.Seal(derivePasskeyKey(seed, accountID), plaintext)
	return Entry{Key: passkeyStoreKey(accountID), Value: []byte(base64.StdEncoding.EncodeToString(wrapped))}, nil
}

func (v *Vault) savePasskeys(accountID string, list []Passkey) error {
	e, err := v.passkeyEntry(accountID, list)
	if err != nil {
		return err
	}
	return v.store.Put(contextBg(), e.Key, e.Value)
}

func accountMetaKey(accountID string) string { return "passkeymeta:" + accountID }

type accountMeta struct {
	Required bool `json:"required"`
}

func passkeyMetaEntry(accountID string, required bool) Entry {
	b, _ := json.Marshal(accountMeta{Required: required})
	return Entry{Key: accountMetaKey(accountID), Value: b}
}

func (v *Vault) savePasskeyMeta(accountID string, required bool) error {
	e := passkeyMetaEntry(accountID, required)
	return v.store.Put(contextBg(), e.Key, e.Value)
}

// HasPasskeys reports whether the account has passkey enforcement enabled.
// A missing or damaged marker/passkey record fails closed: if the state ever
// recorded passkeys for this account, enforcement stays on.
func (v *Vault) HasPasskeys(accountID string) bool {
	raw, err := v.store.Get(contextBg(), accountMetaKey(accountID))
	if err == nil {
		var m accountMeta
		if json.Unmarshal(raw, &m) == nil {
			return m.Required
		}
		return true // unreadable marker: fail closed
	}
	if !errors.Is(err, ErrNotFound) {
		return true // damaged or deleted-under-manifest marker: fail closed
	}
	if secured, ok := v.store.(*secureStore); ok && secured.HasRecord(accountMetaKey(accountID)) {
		return true
	}
	list, lerr := v.loadPasskeys(accountID)
	if lerr != nil {
		return !errors.Is(lerr, ErrNotFound) && lerr.Error() != ""
	}
	return len(list) > 0
}

func validPasskeys(passkeys []Passkey) error {
	if len(passkeys) == 0 {
		return errors.New("vault: at least one passkey is required")
	}
	seen := map[string]bool{}
	for i := range passkeys {
		p := &passkeys[i]
		if p.ID == "" || p.PublicKey == "" {
			return errors.New("vault: passkey needs id and public_key")
		}
		if _, err := parsePasskeyPublicKey(p.PublicKey); err != nil {
			return fmt.Errorf("vault: passkey %s: %w", p.ID, err)
		}
		if seen[p.ID] {
			return errors.New("vault: duplicate passkey id")
		}
		seen[p.ID] = true
	}
	return nil
}

func validRecoveryHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil
}

func (v *Vault) pinPasskeysFromEnvelope(accountID string, passkeys []Passkey, recoveryHash string) ([]Entry, error) {
	if len(passkeys) == 0 {
		if recoveryHash != "" {
			return nil, errors.New("vault: a recovery code requires a passkey at setup")
		}
		if v.strictEnvelope && !v.HasPasskeys(accountID) {
			return nil, errors.New("vault: production requires the first key to set up a passkey")
		}
		return nil, nil
	}
	existing, err := v.loadPasskeys(accountID)
	if err != nil {
		return nil, err
	}
	if len(existing) > 0 {
		return nil, errors.New("vault: account already has passkeys; add more with a signed assertion")
	}
	if err := validPasskeys(passkeys); err != nil {
		return nil, err
	}
	if !validRecoveryHash(recoveryHash) {
		return nil, errors.New("vault: a recovery code hash is required at setup")
	}
	pe, err := v.passkeyEntry(accountID, passkeys)
	if err != nil {
		return nil, err
	}
	re, err := v.recoveryEntry(accountID, recoveryHash)
	if err != nil {
		return nil, err
	}
	return []Entry{pe, passkeyMetaEntry(accountID, true), re}, nil
}

func recoveryStoreKey(accountID string) string { return "recovery:" + accountID }

func (v *Vault) loadRecoveryHash(accountID string) (string, error) {
	raw, err := v.store.Get(contextBg(), recoveryStoreKey(accountID))
	if err != nil {
		return "", err
	}
	wrapped, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil {
		return "", err
	}
	seed, _, err := v.loadOrCreateSeed(accountID)
	if err != nil {
		return "", err
	}
	defer state.Zeroize(seed)
	plaintext, err := state.Open(deriveBoxKey(seed, accountID, "--recovery--"), wrapped)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

func (v *Vault) recoveryEntry(accountID, hash string) (Entry, error) {
	seed, _, err := v.loadOrCreateSeed(accountID)
	if err != nil {
		return Entry{}, err
	}
	defer state.Zeroize(seed)
	wrapped := state.Seal(deriveBoxKey(seed, accountID, "--recovery--"), []byte(hash))
	return Entry{Key: recoveryStoreKey(accountID), Value: []byte(base64.StdEncoding.EncodeToString(wrapped))}, nil
}

func (v *Vault) saveRecoveryHash(accountID, hash string) error {
	e, err := v.recoveryEntry(accountID, hash)
	if err != nil {
		return err
	}
	return v.store.Put(contextBg(), e.Key, e.Value)
}

// ListPasskeys returns the account's stored passkeys (public metadata only).
func (v *Vault) ListPasskeys(accountID string) ([]Passkey, error) {
	return v.loadPasskeys(accountID)
}

// ClearPasskeys removes an account's passkeys and recovery code. It exists only
// for development recovery when every passkey was lost before recovery codes
// existed; the HTTP surface requires NEXQLOUD_ALLOW_PASSKEY_RESET=1.
func (v *Vault) ClearPasskeys(accountID string) error {
	pe, err := v.passkeyEntry(accountID, nil)
	if err != nil {
		return err
	}
	re, err := v.recoveryEntry(accountID, "")
	if err != nil {
		return err
	}
	return v.store.PutBatch(contextBg(), []Entry{pe, passkeyMetaEntry(accountID, false), re})
}

// ResetPasskeysWithRecovery replaces the account's passkeys and recovery code
// when the customer lost every passkey and presents their recovery code hash.
func (v *Vault) ResetPasskeysWithRecovery(accountID string, passkeys []Passkey, codeHash, newCodeHash string) error {
	if !validRecoveryHash(codeHash) || !validRecoveryHash(newCodeHash) {
		return errors.New("vault: recovery code hash must be 64 hex characters")
	}
	if err := validPasskeys(passkeys); err != nil {
		return err
	}
	stored, err := v.loadRecoveryHash(accountID)
	if err != nil || stored == "" {
		return errors.New("vault: no recovery code is set for this account")
	}
	if !hmacEqual([]byte(stored), []byte(codeHash)) {
		return errors.New("vault: recovery code does not match")
	}
	pe, err := v.passkeyEntry(accountID, passkeys)
	if err != nil {
		return err
	}
	re, err := v.recoveryEntry(accountID, newCodeHash)
	if err != nil {
		return err
	}
	return v.store.PutBatch(contextBg(), []Entry{pe, passkeyMetaEntry(accountID, true), re})
}

// AddPasskey adds or replaces a passkey after verifying an assertion from an
// existing passkey over the action and the new passkey.
func (v *Vault) AddPasskey(accountID string, newPasskey Passkey, assertion Assertion) error {
	if newPasskey.ID == "" || newPasskey.PublicKey == "" {
		return errors.New("vault: passkey needs id and public_key")
	}
	if _, err := parsePasskeyPublicKey(newPasskey.PublicKey); err != nil {
		return fmt.Errorf("vault: passkey: %w", err)
	}
	list, err := v.loadPasskeys(accountID)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return errors.New("vault: no passkey yet; the first one must be sealed in the envelope")
	}
	challenge, err := passkeyAddChallenge(accountID, newPasskey)
	if err != nil {
		return err
	}
	if err := v.verifyAssertion(accountID, challenge, assertion); err != nil {
		return err
	}
	replaced := false
	for i := range list {
		if list[i].ID == newPasskey.ID {
			list[i] = newPasskey
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, newPasskey)
	}
	return v.savePasskeys(accountID, list)
}

// VerifySignedRule verifies the passkey assertion bound to a rule payload: the
// WebAuthn challenge is sha256(canonical {account_id, rule_id, rule, version}).
func (v *Vault) VerifySignedRule(accountID, ruleID, rule string, version int, assertion Assertion) error {
	if version <= 0 {
		return errors.New("vault: rule version must be positive")
	}
	challenge, err := ruleChallenge(accountID, ruleID, rule, version)
	if err != nil {
		return err
	}
	return v.verifyAssertion(accountID, challenge, assertion)
}

// VerifyApprovalDecision verifies the assertion for an approve decision.
func (v *Vault) VerifyApprovalDecision(accountID, approvalID, decision string, assertion Assertion) error {
	challenge, err := approvalChallenge(accountID, approvalID, decision)
	if err != nil {
		return err
	}
	return v.verifyAssertion(accountID, challenge, assertion)
}

// VerifyAgentBlocked verifies the assertion for unblocking an agent.
func (v *Vault) VerifyAgentBlocked(accountID, agentID string, blocked bool, assertion Assertion) error {
	challenge, err := agentBlockedChallenge(accountID, agentID, blocked)
	if err != nil {
		return err
	}
	return v.verifyAssertion(accountID, challenge, assertion)
}

func canonicalChallenge(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}

func ruleChallenge(accountID, ruleID, rule string, version int) ([]byte, error) {
	return canonicalChallenge(struct {
		Action    string `json:"action"`
		AccountID string `json:"account_id"`
		RuleID    string `json:"rule_id"`
		Rule      string `json:"rule"`
		Version   int    `json:"version"`
	}{"set_rule", accountID, ruleID, rule, version})
}

func approvalChallenge(accountID, approvalID, decision string) ([]byte, error) {
	return canonicalChallenge(struct {
		Action     string `json:"action"`
		AccountID  string `json:"account_id"`
		ApprovalID string `json:"approval_id"`
		Decision   string `json:"decision"`
	}{"approval", accountID, approvalID, decision})
}

type actionChallengeRecord struct {
	Action      string `json:"action"`
	AccountID   string `json:"account_id"`
	PayloadHash string `json:"payload_hash"`
	Challenge   string `json:"challenge"`
	ExpiresAt   int64  `json:"expires_at"`
	Used        bool   `json:"used"`
}

func actionChallengeKey(nonce string) string { return "actionchallenge:" + nonce }

func (v *Vault) actionChallengePayload(action string, fields map[string]any) []byte {
	m := map[string]any{"action": action}
	for k, val := range fields {
		m[k] = val
	}
	b, _ := json.Marshal(m)
	return b
}

// IssueActionChallenge returns a one-time challenge bound to the action payload
// (e.g. unblocking this agent, adding this passkey). The client signs the
// challenge bytes; the nonce is single-use and short-lived.
func (v *Vault) IssueActionChallenge(accountID, action string, fields map[string]any) (nonce, challengeHex string, err error) {
	if accountID == "" {
		return "", "", errors.New("vault: account id required")
	}
	nb := make([]byte, 24)
	cb := make([]byte, 32)
	if _, err := rand.Read(nb); err != nil {
		return "", "", err
	}
	if _, err := rand.Read(cb); err != nil {
		return "", "", err
	}
	nonce = hex.EncodeToString(nb)
	challengeHex = hex.EncodeToString(cb)
	payload := v.actionChallengePayload(action, fields)
	sum := sha256.Sum256(payload)
	rec := actionChallengeRecord{
		Action: action, AccountID: accountID, PayloadHash: hex.EncodeToString(sum[:]),
		Challenge: challengeHex, ExpiresAt: time.Now().Add(5 * time.Minute).UnixNano(),
	}
	raw, _ := json.Marshal(rec)
	if err := v.store.Put(contextBg(), actionChallengeKey(nonce), raw); err != nil {
		return "", "", err
	}
	return nonce, challengeHex, nil
}

func (v *Vault) consumeActionChallenge(accountID, action string, fields map[string]any, nonce string) ([]byte, error) {
	if nonce == "" {
		return nil, errors.New("vault: action challenge nonce required")
	}
	v.actionMu.Lock()
	defer v.actionMu.Unlock()
	key := actionChallengeKey(nonce)
	raw, err := v.store.Get(contextBg(), key)
	if err != nil {
		return nil, errors.New("vault: unknown or expired action challenge")
	}
	var rec actionChallengeRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, errors.New("vault: invalid action challenge")
	}
	if rec.Used || time.Now().UnixNano() > rec.ExpiresAt || rec.Action != action || rec.AccountID != accountID {
		return nil, errors.New("vault: action challenge is not valid for this action")
	}
	sum := sha256.Sum256(v.actionChallengePayload(action, fields))
	if hex.EncodeToString(sum[:]) != rec.PayloadHash {
		return nil, errors.New("vault: action challenge does not match this request")
	}
	rec.Used = true
	updated, _ := json.Marshal(rec)
	if err := v.store.Put(contextBg(), key, updated); err != nil {
		return nil, err
	}
	ch, err := hex.DecodeString(rec.Challenge)
	if err != nil || len(ch) != 32 {
		return nil, errors.New("vault: invalid action challenge encoding")
	}
	return ch, nil
}

// VerifyAgentBlockedOneShot verifies a one-time unblock challenge.
func (v *Vault) VerifyAgentBlockedOneShot(ctx context.Context, accountID, agentID string, blocked bool, nonce string, assertion Assertion) error {
	fields := map[string]any{"account_id": accountID, "agent_id": agentID, "blocked": blocked}
	ch, err := v.consumeActionChallenge(accountID, "agent_blocked", fields, nonce)
	if err != nil {
		return err
	}
	return v.verifyAssertion(accountID, ch, assertion)
}

// AddPasskeyOneShot verifies a one-time passkey-add challenge.
func (v *Vault) AddPasskeyOneShot(ctx context.Context, accountID string, newPasskey Passkey, nonce string, assertion Assertion) error {
	if newPasskey.ID == "" || newPasskey.PublicKey == "" {
		return errors.New("vault: passkey needs id and public_key")
	}
	if _, err := parsePasskeyPublicKey(newPasskey.PublicKey); err != nil {
		return fmt.Errorf("vault: passkey: %w", err)
	}
	fields := map[string]any{
		"account_id": accountID,
		"passkey": map[string]any{
			"id": newPasskey.ID, "public_key": newPasskey.PublicKey, "sign_count": newPasskey.SignCount,
		},
	}
	ch, err := v.consumeActionChallenge(accountID, "passkey_add", fields, nonce)
	if err != nil {
		return err
	}
	if err := v.verifyAssertion(accountID, ch, assertion); err != nil {
		return err
	}
	list, err := v.loadPasskeys(accountID)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return errors.New("vault: no passkey yet; the first one must be sealed in the envelope")
	}
	replaced := false
	for i := range list {
		if list[i].ID == newPasskey.ID {
			list[i] = newPasskey
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, newPasskey)
	}
	return v.savePasskeys(accountID, list)
}

func newKeyChallenge(accountID, keyID, service, serviceName string, hosts []string, rules string) ([]byte, error) {
	return canonicalChallenge(struct {
		Action      string   `json:"action"`
		AccountID   string   `json:"account_id"`
		KeyID       string   `json:"key_id"`
		Service     string   `json:"service"`
		ServiceName string   `json:"service_name"`
		Hosts       []string `json:"hosts"`
		Rules       string   `json:"rules"`
	}{"new_key", accountID, keyID, service, serviceName, hosts, rules})
}

func agentBlockedChallenge(accountID, agentID string, blocked bool) ([]byte, error) {
	return canonicalChallenge(struct {
		Action    string `json:"action"`
		AccountID string `json:"account_id"`
		AgentID   string `json:"agent_id"`
		Blocked   bool   `json:"blocked"`
	}{"agent_blocked", accountID, agentID, blocked})
}

func passkeyAddChallenge(accountID string, p Passkey) ([]byte, error) {
	return canonicalChallenge(struct {
		Action    string `json:"action"`
		AccountID string `json:"account_id"`
		Passkey   struct {
			ID        string `json:"id"`
			PublicKey string `json:"public_key"`
			SignCount uint32 `json:"sign_count"`
		} `json:"passkey"`
	}{"passkey_add", accountID, struct {
		ID        string `json:"id"`
		PublicKey string `json:"public_key"`
		SignCount uint32 `json:"sign_count"`
	}{p.ID, p.PublicKey, p.SignCount}})
}

func allowedPasskeyOrigins() []string {
	raw := strings.TrimSpace(os.Getenv("NEXQLOUD_PASSKEY_ORIGINS"))
	var out []string
	for _, o := range strings.Split(raw, ",") {
		if o = strings.TrimSpace(o); o != "" {
			out = append(out, strings.TrimRight(o, "/"))
		}
	}
	return out
}

func passkeyRPID(origin string) string {
	if rp := strings.TrimSpace(os.Getenv("NEXQLOUD_PASSKEY_RPID")); rp != "" {
		return rp
	}
	if u, err := url.Parse(origin); err == nil {
		return u.Hostname()
	}
	return ""
}

// verifyAssertion checks a WebAuthn assertion against the account's passkeys
// for the expected challenge (derived from what is being approved).
func (v *Vault) verifyAssertion(accountID string, expectedChallenge []byte, a Assertion) error {
	if a.CredentialID == "" || a.AuthenticatorData == "" || a.ClientDataJSON == "" || a.Signature == "" {
		return errors.New("vault: incomplete passkey assertion")
	}
	list, err := v.loadPasskeys(accountID)
	if err != nil {
		return err
	}
	idx := -1
	for i := range list {
		if list[i].ID == a.CredentialID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errors.New("vault: unknown passkey")
	}
	pk := list[idx]
	pub, err := parsePasskeyPublicKey(pk.PublicKey)
	if err != nil {
		return err
	}

	clientDataRaw, err := decodeB64Flexible(a.ClientDataJSON)
	if err != nil {
		return fmt.Errorf("vault: client data: %w", err)
	}
	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(clientDataRaw, &cd); err != nil {
		return fmt.Errorf("vault: client data json: %w", err)
	}
	if cd.Type != "webauthn.get" {
		return errors.New("vault: passkey assertion type must be webauthn.get")
	}
	gotChallenge, err := decodeB64Flexible(cd.Challenge)
	if err != nil || !hmacEqual(gotChallenge, expectedChallenge) {
		return errors.New("vault: passkey challenge does not match what is being approved")
	}
	origins := allowedPasskeyOrigins()
	if len(origins) == 0 {
		return errors.New("vault: no passkey origins configured")
	}
	originOK := false
	for _, o := range origins {
		if strings.EqualFold(o, strings.TrimRight(cd.Origin, "/")) {
			originOK = true
			break
		}
	}
	if !originOK {
		return fmt.Errorf("vault: passkey origin %q not allowed", cd.Origin)
	}

	authData, err := decodeB64Flexible(a.AuthenticatorData)
	if err != nil || len(authData) < 37 {
		return errors.New("vault: invalid authenticator data")
	}
	rpHash := sha256.Sum256([]byte(passkeyRPID(cd.Origin)))
	if len(authData) < 32 || !hmacEqual(authData[:32], rpHash[:]) {
		return errors.New("vault: passkey relying party does not match")
	}
	flags := authData[32]
	if flags&0x01 == 0 {
		return errors.New("vault: passkey user not present")
	}
	if flags&0x04 == 0 {
		return errors.New("vault: passkey user not verified")
	}
	signCount := binary.BigEndian.Uint32(authData[33:37])
	if pk.SignCount > 0 && signCount <= pk.SignCount {
		return errors.New("vault: passkey assertion replayed (sign count did not advance)")
	}

	sig, err := decodeB64Flexible(a.Signature)
	if err != nil {
		return errors.New("vault: invalid passkey signature encoding")
	}
	clientHash := sha256.Sum256(clientDataRaw)
	toVerify := append(append([]byte{}, authData...), clientHash[:]...)
	signedHash := sha256.Sum256(toVerify)
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(key, signedHash[:], sig) {
			return errors.New("vault: passkey signature invalid")
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(key, toVerify, sig) {
			return errors.New("vault: passkey signature invalid")
		}
	default:
		return errors.New("vault: unsupported passkey key type")
	}
	// Replay guard: a signed assertion can never be accepted twice, even when
	// the authenticator reports sign count 0 (synced/software passkeys).
	assertionHash := sha256.Sum256([]byte(a.CredentialID + "\x00" + a.Signature + "\x00" + a.ClientDataJSON))
	usedKey := "usedassert:" + accountID + ":" + hex.EncodeToString(assertionHash[:])
	if _, uerr := v.store.Get(contextBg(), usedKey); uerr == nil {
		return errors.New("vault: passkey assertion already used")
	}
	list[idx].SignCount = signCount
	pe, err := v.passkeyEntry(accountID, list)
	if err != nil {
		return err
	}
	return v.store.PutBatch(contextBg(), []Entry{pe, {Key: usedKey, Value: []byte("1")}})
}

func hmacEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// nowUTC is separate for tests.
var nowUTC = func() time.Time { return time.Now().UTC() }
