package vault

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

func serviceStoreKey(accountID, name string) string {
	return "service:" + accountID + "\x00" + name
}

// normalizeServiceName lowercases and checks a name. Empty means the secret
// has no name and cannot be reached by a gate key.
func normalizeServiceName(name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return "", nil
	}
	if len(name) > 64 {
		return "", errors.New("vault: service name is too long")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return "", fmt.Errorf("vault: invalid service name %q", name)
	}
	return name, nil
}

// serviceNameEntries checks that a name is unique in the account and that the
// key does not already carry another name, returning the index entry to write.
func (v *Vault) serviceNameEntries(ctx context.Context, accountID, keyID, name string) ([]Entry, error) {
	if name == "" {
		return nil, nil
	}
	key := serviceStoreKey(accountID, name)
	raw, err := v.store.Get(ctx, key)
	if err == nil && strings.TrimSpace(string(raw)) != keyID {
		return nil, fmt.Errorf("vault: service name %q is already used by another secret", name)
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	lister, ok := v.store.(interface{ ListKeys() []string })
	if !ok {
		return nil, errors.New("vault: service name index needs the state manifest")
	}
	prefix := "service:" + accountID + "\x00"
	for _, k := range lister.ListKeys() {
		if k == key {
			continue
		}
		otherName, isService := strings.CutPrefix(k, prefix)
		if !isService {
			continue
		}
		owner, gerr := v.store.Get(ctx, k)
		if gerr != nil {
			if errors.Is(gerr, ErrNotFound) {
				continue
			}
			return nil, gerr
		}
		if strings.TrimSpace(string(owner)) == keyID {
			return nil, fmt.Errorf("vault: sealed key already has service name %q", otherName)
		}
	}
	return []Entry{{Key: key, Value: []byte(keyID)}}, nil
}

// ServiceKeyID resolves a service name to the key id sealed with it.
func (v *Vault) ServiceKeyID(ctx context.Context, accountID, name string) (string, error) {
	norm, err := normalizeServiceName(name)
	if err != nil {
		return "", err
	}
	if norm == "" || accountID == "" {
		return "", ErrNotFound
	}
	raw, err := v.store.Get(ctx, serviceStoreKey(accountID, norm))
	if err != nil {
		return "", err
	}
	keyID := strings.TrimSpace(string(raw))
	if keyID == "" {
		return "", ErrNotFound
	}
	return keyID, nil
}

// DeleteKey removes a secret's sealed box, rules and name index entry in one
// batch so a deleted name can never route a call again.
func (v *Vault) DeleteKey(ctx context.Context, accountID, keyID string) error {
	if accountID == "" || keyID == "" {
		return fmt.Errorf("vault: account id and key id are required")
	}
	owner, err := v.store.Get(ctx, keyOwnerKey(keyID))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	if strings.TrimSpace(string(owner)) != accountID {
		return ErrNotFound
	}
	entries := []Entry{
		{Key: keyOwnerKey(keyID), Delete: true},
		{Key: rulesStoreKey(keyID), Delete: true},
		{Key: "rulever:" + keyID, Delete: true},
		{Key: pauseMarkerKey(keyID), Delete: true},
	}
	_, host, err := v.GetBoxByKeyID(accountID, keyID)
	if err == nil {
		entries = append(entries, Entry{Key: boxIDStoreKey(accountID, keyID), Delete: true})
		if byHost, herr := v.GetBox(accountID, host); herr == nil && byHost.KeyID == keyID {
			entries = append(entries, Entry{Key: boxStoreKey(accountID, host), Delete: true})
		} else if herr != nil && !errors.Is(herr, ErrNotFound) {
			return herr
		}
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	lister, ok := v.store.(interface{ ListKeys() []string })
	if !ok {
		return errors.New("vault: deleting a key needs the state manifest")
	}
	prefix := "service:" + accountID + "\x00"
	for _, k := range lister.ListKeys() {
		if _, isService := strings.CutPrefix(k, prefix); !isService {
			continue
		}
		raw, gerr := v.store.Get(ctx, k)
		if gerr != nil {
			if errors.Is(gerr, ErrNotFound) {
				continue
			}
			return gerr
		}
		if strings.TrimSpace(string(raw)) == keyID {
			entries = append(entries, Entry{Key: k, Delete: true})
		}
	}
	return v.store.PutBatch(ctx, entries)
}
