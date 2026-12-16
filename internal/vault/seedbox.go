package vault

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"nexqloud-sealed/internal/derive/state"
)

const seedIndexKey = "seeds:index"

// A per-account random seed is born inside the chip and stored only wrapped
// under the chip key. Every box for the account is locked under a key derived
// from that seed, so the seal key (which may change every release) can never
// open stored boxes and each account's box is independent of every other.

func seedStoreKey(accountID string) string { return "seed:" + accountID }

func contextBg() context.Context { return context.Background() }

// deriveSeedWrapKey derives the 32-byte key that wraps account seeds and the
// vault's own gate secrets under the chip secret + measurement binding.
func deriveSeedWrapKey(chip, attestBind []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, chip, attestBind, "sealed-vault-seedwrap/1", 32)
}

// deriveBoxKey derives the key that locks one (account, service) box.
func deriveBoxKey(seed []byte, accountID, service string) []byte {
	k, err := hkdf.Key(sha256.New, seed, nil, "sealed-vault-box/1\x00"+accountID+"\x00"+service, 32)
	if err != nil {
		// hkdf.Key only errors on absurd sizes; keep signature simple for callers.
		panic(fmt.Sprintf("derive box key: %v", err))
	}
	return k
}

// loadOrCreateSeed returns the account seed and its chip-wrapped form. The
// first call creates a random 32-byte seed inside the chip.
func (v *Vault) loadOrCreateSeed(accountID string) ([]byte, []byte, error) {
	if wrapped, err := v.store.Get(context.Background(), seedStoreKey(accountID)); err == nil && len(wrapped) > 0 {
		if raw, derr := base64.StdEncoding.DecodeString(string(wrapped)); derr == nil {
			wrapped = raw
		}
		seed, err := state.Open(v.chipWrapKey, wrapped)
		if err != nil {
			return nil, nil, fmt.Errorf("vault: open account seed: %w", err)
		}
		return seed, wrapped, nil
	}
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	wrapped := state.Seal(v.chipWrapKey, seed)
	if err := v.store.Put(context.Background(), seedStoreKey(accountID), []byte(base64.StdEncoding.EncodeToString(wrapped))); err != nil {
		return nil, nil, err
	}
	if err := v.addSeedIndex(accountID); err != nil {
		return nil, nil, err
	}
	return seed, wrapped, nil
}

func (v *Vault) addSeedIndex(accountID string) error {
	var accounts []string
	if raw, err := v.store.Get(context.Background(), seedIndexKey); err == nil {
		_ = json.Unmarshal(raw, &accounts)
	}
	for _, a := range accounts {
		if a == accountID {
			return nil
		}
	}
	accounts = append(accounts, accountID)
	b, err := json.Marshal(accounts)
	if err != nil {
		return err
	}
	return v.store.Put(context.Background(), seedIndexKey, b)
}

// listAccountSeeds opens every account seed the vault holds (for handoff).
func (v *Vault) listAccountSeeds() (map[string][]byte, error) {
	out := map[string][]byte{}
	raw, err := v.store.Get(context.Background(), seedIndexKey)
	if err != nil {
		return out, nil
	}
	var accounts []string
	if err := json.Unmarshal(raw, &accounts); err != nil {
		return nil, err
	}
	for _, a := range accounts {
		seed, _, err := v.loadOrCreateSeed(a)
		if err != nil {
			return nil, err
		}
		out[a] = seed
	}
	return out, nil
}

// storeRawSeed plants a seed handed off from another vault, wrapped under this
// vault's chip key.
func (v *Vault) storeRawSeed(accountID string, seed []byte) error {
	if len(seed) != 32 {
		return fmt.Errorf("seed for %s is not 32 bytes", accountID)
	}
	wrapped := state.Seal(v.chipWrapKey, seed)
	if err := v.store.Put(context.Background(), seedStoreKey(accountID), []byte(base64.StdEncoding.EncodeToString(wrapped))); err != nil {
		return err
	}
	return v.addSeedIndex(accountID)
}
