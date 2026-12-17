package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ErrNotFound is returned when a store key has no blob.
var ErrNotFound = errors.New("vault: store key not found")

// Entry is one key/value record in a batch save. Restricting marks a record
// that only narrows access, which may use the disk space reserved for it.
type Entry struct {
	Key         string
	Value       []byte
	Restricting bool
	Delete      bool
}

// Store is the ciphertext-at-rest location the vault reads and writes. The
// vault is near-stateless: each gated call fetches the sealed blobs it needs,
// decrypts in the TEE, and wipes. Values are always ciphertext (or a stand-in
// fingerprint's account id), never a plaintext key. Keys are opaque strings.
// PutBatch saves entries as one unit: after a crash either all of them or none.
// PutRestricting is PutBatch for saves that only narrow access.
type Store interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key string, value []byte) error
	PutBatch(ctx context.Context, entries []Entry) error
	PutRestricting(ctx context.Context, entries []Entry) error
}

// memStore keeps blobs in memory: the dev/test default when no store dir is
// configured. Ciphertext does not persist outside the process.
type memStore struct {
	mu sync.RWMutex
	m  map[string][]byte
}

func newMemStore() *memStore { return &memStore{m: map[string][]byte{}} }

func (s *memStore) Get(_ context.Context, key string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.m[key]
	if !ok {
		return nil, ErrNotFound
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

func (s *memStore) Put(ctx context.Context, key string, value []byte) error {
	return s.PutBatch(ctx, []Entry{{Key: key, Value: value}})
}

func (s *memStore) PutBatch(ctx context.Context, entries []Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range entries {
		if e.Delete {
			delete(s.m, e.Key)
			continue
		}
		cp := make([]byte, len(e.Value))
		copy(cp, e.Value)
		s.m[e.Key] = cp
	}
	return nil
}

func (s *memStore) PutRestricting(ctx context.Context, entries []Entry) error {
	return s.PutBatch(ctx, entries)
}

// fileStore keeps one blob per file under dir, named by the hash of the key.
// It is the POC's shared-store stand-in: ciphertext lives on disk outside the
// vault process. A real object store / Postgres replaces it in W3.
type fileStore struct {
	dir string
	mu  sync.Mutex
}

func newFileStore(dir string) (*fileStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &fileStore{dir: dir}, nil
}

func (s *fileStore) path(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:]))
}

func (s *fileStore) Get(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(s.path(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *fileStore) Put(ctx context.Context, key string, value []byte) error {
	return s.PutBatch(ctx, []Entry{{Key: key, Value: value}})
}

func (s *fileStore) PutBatch(_ context.Context, entries []Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range entries {
		if e.Delete {
			if err := os.Remove(s.path(e.Key)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		if err := os.WriteFile(s.path(e.Key), e.Value, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (s *fileStore) PutRestricting(ctx context.Context, entries []Entry) error {
	return s.PutBatch(ctx, entries)
}

// openStore picks the store: the measured state disk (NEXQLOUD_STATE_DEV) in the
// deployed guest, else a directory (NEXQLOUD_VAULT_STORE_DIR), else memory.
func openStore() (Store, error) {
	if dev := strings.TrimSpace(os.Getenv("NEXQLOUD_STATE_DEV")); dev != "" {
		return newBlockStore(dev)
	}
	if dir := os.Getenv("NEXQLOUD_VAULT_STORE_DIR"); dir != "" {
		return newFileStore(dir)
	}
	return newMemStore(), nil
}
