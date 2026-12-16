package vault

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"

	"nexqloud-sealed/internal/derive/state"
)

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
	return seed, wrapped, nil
}
