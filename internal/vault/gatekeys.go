package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"
)

const (
	gateKeyLivePrefix = "sbg_live_"
	gateKeyTestPrefix = "sbg_test_"
)

var (
	ErrGateKeyRetired = errors.New("vault: gate key retired")
	ErrGateKeyExpired = errors.New("vault: gate key expired")
)

// GateKeyRecord is what a gate key hash resolves to inside the gate.
type GateKeyRecord struct {
	AccountID       string   `json:"account_id"`
	AgentID         string   `json:"agent_id"`
	ValidUntil      string   `json:"valid_until,omitempty"`
	AllowedNetworks []string `json:"allowed_networks,omitempty"`
}

// GateKeyInput is one key in a replacement set. Only its hash reaches the vault.
type GateKeyInput struct {
	Hash            string   `json:"hash"`
	ValidUntil      string   `json:"valid_until"`
	AllowedNetworks []string `json:"allowed_networks"`
}

// IsGateKey reports whether a presented key is a gate key (one per bot).
func IsGateKey(key string) bool {
	return strings.HasPrefix(key, gateKeyLivePrefix) || strings.HasPrefix(key, gateKeyTestPrefix)
}

func gateKeyStoreKey(hash string) string { return "gatekey:" + hash }

func gateKeyIndexKey(accountID, agentID string) string {
	return "gatekeyidx:" + accountID + "\x00" + agentID
}

func forgottenGateKeyKey(hash string) string { return "forgotten:gatekey:" + hash }

func gateKeyHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func validGateKeyHash(hash string) bool {
	if len(hash) != 64 {
		return false
	}
	for i := 0; i < len(hash); i++ {
		c := hash[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func parseValidUntil(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("vault: invalid valid_until")
	}
	return t.UTC(), nil
}

func parseAllowedNetworks(list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, raw := range list {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("vault: invalid allowed network %q", raw)
		}
		out = append(out, p)
	}
	return out, nil
}

func canonicalNetworks(list []string) ([]string, error) {
	prefixes, err := parseAllowedNetworks(list)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return out, nil
}

func (v *Vault) gateKeyRetired(ctx context.Context, hash string) (bool, error) {
	if _, err := v.store.Get(ctx, forgottenGateKeyKey(hash)); err == nil {
		return true, nil
	} else if !errors.Is(err, ErrNotFound) {
		return false, err
	}
	return false, nil
}

// ReplaceGateKeys sets an agent's complete set of gate keys in one batch. A
// hash missing from the list is revoked and tombstoned for good, a new hash
// that is already tombstoned is refused, and a stored valid_until is never
// moved later.
func (v *Vault) ReplaceGateKeys(ctx context.Context, accountID, agentID string, keys []GateKeyInput) error {
	v.gateKeyMu.Lock()
	defer v.gateKeyMu.Unlock()
	if accountID == "" || agentID == "" {
		return errors.New("vault: account id and agent id are required")
	}
	type entry struct {
		hash       string
		validUntil time.Time
		networks   []string
	}
	next := make([]entry, 0, len(keys))
	keep := map[string]bool{}
	for _, in := range keys {
		hash := strings.TrimSpace(in.Hash)
		if !validGateKeyHash(hash) {
			return errors.New("vault: gate key hash must be 64 lowercase hex characters")
		}
		if keep[hash] {
			return errors.New("vault: duplicate gate key hash in one set")
		}
		retired, err := v.gateKeyRetired(ctx, hash)
		if err != nil {
			return err
		}
		if retired {
			return ErrGateKeyRetired
		}
		validUntil, err := parseValidUntil(in.ValidUntil)
		if err != nil {
			return err
		}
		networks, err := canonicalNetworks(in.AllowedNetworks)
		if err != nil {
			return err
		}
		keep[hash] = true
		next = append(next, entry{hash: hash, validUntil: validUntil, networks: networks})
	}

	var previous []string
	if raw, err := v.store.Get(ctx, gateKeyIndexKey(accountID, agentID)); err == nil {
		if uerr := json.Unmarshal(raw, &previous); uerr != nil {
			return errors.New("vault: gate key index is damaged")
		}
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}

	var entries []Entry
	for _, hash := range previous {
		if keep[hash] {
			continue
		}
		entries = append(entries,
			Entry{Key: gateKeyStoreKey(hash), Delete: true},
			Entry{Key: forgottenGateKeyKey(hash), Value: []byte("1")},
		)
	}

	for _, e := range next {
		raw, err := v.store.Get(ctx, gateKeyStoreKey(e.hash))
		if err == nil {
			var stored GateKeyRecord
			if uerr := json.Unmarshal(raw, &stored); uerr != nil || stored.AccountID == "" || stored.AgentID == "" {
				return errors.New("vault: stored gate key record is damaged")
			}
			if stored.AccountID != accountID || stored.AgentID != agentID {
				return errors.New("vault: gate key hash belongs to another agent")
			}
			storedUntil, perr := parseValidUntil(stored.ValidUntil)
			if perr != nil {
				return errors.New("vault: stored gate key record is damaged")
			}
			if validUntilExtends(storedUntil, e.validUntil) {
				return errors.New("vault: gate key expiry cannot be extended")
			}
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		rec := GateKeyRecord{
			AccountID:       accountID,
			AgentID:         agentID,
			ValidUntil:      e.validUntil.UTC().Format(time.RFC3339),
			AllowedNetworks: e.networks,
		}
		if e.validUntil.IsZero() {
			rec.ValidUntil = ""
		}
		b, merr := json.Marshal(rec)
		if merr != nil {
			return merr
		}
		entries = append(entries, Entry{Key: gateKeyStoreKey(e.hash), Value: b})
	}

	hashes := make([]string, 0, len(next))
	for _, e := range next {
		hashes = append(hashes, e.hash)
	}
	sort.Strings(hashes)
	if len(hashes) == 0 {
		entries = append(entries, Entry{Key: gateKeyIndexKey(accountID, agentID), Delete: true})
	} else {
		idx, merr := json.Marshal(hashes)
		if merr != nil {
			return merr
		}
		entries = append(entries, Entry{Key: gateKeyIndexKey(accountID, agentID), Value: idx})
	}
	return v.store.PutBatch(ctx, entries)
}

func validUntilExtends(stored, next time.Time) bool {
	if next.IsZero() {
		return !stored.IsZero()
	}
	if stored.IsZero() {
		return false
	}
	return next.After(stored)
}

// LookupGateKey resolves a presented gate key to its record. A retired,
// missing, damaged or expired key is refused.
func (v *Vault) LookupGateKey(ctx context.Context, key string) (GateKeyRecord, error) {
	hash := gateKeyHash(key)
	retired, err := v.gateKeyRetired(ctx, hash)
	if err != nil {
		return GateKeyRecord{}, err
	}
	if retired {
		return GateKeyRecord{}, ErrGateKeyRetired
	}
	raw, err := v.store.Get(ctx, gateKeyStoreKey(hash))
	if err != nil {
		return GateKeyRecord{}, err
	}
	var rec GateKeyRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return GateKeyRecord{}, errors.New("vault: gate key record is damaged")
	}
	if rec.AccountID == "" || rec.AgentID == "" {
		return GateKeyRecord{}, errors.New("vault: gate key record is incomplete")
	}
	until, err := parseValidUntil(rec.ValidUntil)
	if err != nil {
		return GateKeyRecord{}, err
	}
	if _, err := parseAllowedNetworks(rec.AllowedNetworks); err != nil {
		return GateKeyRecord{}, err
	}
	if !until.IsZero() && time.Now().UTC().After(until) {
		return GateKeyRecord{}, ErrGateKeyExpired
	}
	return rec, nil
}

func callerAddress(remoteAddr string) (netip.Addr, bool) {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func callerAllowed(networks []string, remoteAddr string) bool {
	if len(networks) == 0 {
		return true
	}
	addr, ok := callerAddress(remoteAddr)
	if !ok {
		return false
	}
	prefixes, err := parseAllowedNetworks(networks)
	if err != nil {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
