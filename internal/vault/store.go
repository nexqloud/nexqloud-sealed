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

// Store is the ciphertext-at-rest location the vault reads and writes. The
// vault is near-stateless: each gated call fetches the sealed blobs it needs,
// decrypts in the TEE, and wipes. Values are always ciphertext (or a stand-in
// fingerprint's account id), never a plaintext key. Keys are opaque strings.
type Store interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key string, value []byte) error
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

func (s *memStore) Put(_ context.Context, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]byte, len(value))
	copy(cp, value)
	s.m[key] = cp
	return nil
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

func (s *fileStore) Put(_ context.Context, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return os.WriteFile(s.path(key), value, 0o600)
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
