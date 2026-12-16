package vault

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nexqloud-sealed/internal/derive/state"
	"nexqloud-sealed/internal/devmode"
)

// secureStore wraps the raw store: every record is sealed with a key derived
// from the chip wrap key and bound to its record name as AAD, so a ciphertext
// copied to another name, tampered with, or deleted is rejected. A manifest
// tracks every record's hash and a monotonic sequence; the signed head is
// published to an external anchor and checked at boot so a rolled-back disk or
// record is refused. Missing or unreadable records fail closed.
type secureStore struct {
	base      Store
	wrap      []byte
	mu        sync.Mutex
	seq       uint64
	root      string
	records   map[string]recordMeta
	anchorURL string
	client    *http.Client
	frozen    atomic.Bool
}

type recordMeta struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

type stateManifest struct {
	Seq     uint64                `json:"seq"`
	Root    string                `json:"root"`
	Records map[string]recordMeta `json:"records"`
}

type signedHead struct {
	Seq       uint64 `json:"seq"`
	Root      string `json:"root"`
	Signature string `json:"signature"`
}

var (
	ErrIntegrity = errors.New("vault: state record failed authentication")
	ErrFrozen    = errors.New("vault: state is frozen during handoff")
)

const manifestStoreKey = "!manifest"

func deriveRecordKey(wrap []byte, name string) ([]byte, error) {
	return hkdf.Key(sha256.New, wrap, nil, "sealed-vault-record/1\x00"+name, 32)
}

func computeRoot(records map[string]recordMeta) string {
	keys := make([]string, 0, len(records))
	for k := range records {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		meta := records[k]
		fmt.Fprintf(h, "%s\x00%d\x00%s\n", k, meta.Seq, meta.Hash)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func newSecureStore(base Store, wrap []byte) (*secureStore, error) {
	s := &secureStore{
		base:     base,
		wrap:     wrap,
		records:  map[string]recordMeta{},
		client:   &http.Client{Timeout: 15 * time.Second},
		anchorURL: strings.TrimSpace(os.Getenv("NEXQLOUD_STATE_ANCHOR_URL")),
	}
	if s.anchorURL == "" && devmode.CompiledOut() {
		return nil, errors.New("state anchor URL is required in production (NEXQLOUD_STATE_ANCHOR_URL)")
	}
	if err := s.loadManifest(); err != nil {
		return nil, err
	}
	if err := s.checkAnchorOnBoot(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *secureStore) sealRecord(name string, value []byte) ([]byte, error) {
	k, err := deriveRecordKey(s.wrap, name)
	if err != nil {
		return nil, err
	}
	return state.SealAAD(k, value, []byte(name)), nil
}

func (s *secureStore) openRecord(name string, blob []byte) ([]byte, error) {
	k, err := deriveRecordKey(s.wrap, name)
	if err != nil {
		return nil, err
	}
	return state.OpenAAD(k, blob, []byte(name))
}

func (s *secureStore) loadManifest() error {
	raw, err := s.base.Get(context.Background(), manifestStoreKey)
	if errors.Is(err, ErrNotFound) {
		return nil // fresh empty state
	}
	if err != nil {
		return err
	}
	plain, err := s.openRecord(manifestStoreKey, raw)
	if err != nil {
		return fmt.Errorf("state manifest: %w", ErrIntegrity)
	}
	var m stateManifest
	if err := json.Unmarshal(plain, &m); err != nil {
		return fmt.Errorf("state manifest: %w", err)
	}
	if m.Records == nil {
		m.Records = map[string]recordMeta{}
	}
	if computeRoot(m.Records) != m.Root {
		return fmt.Errorf("state manifest: %w", ErrIntegrity)
	}
	s.seq, s.root, s.records = m.Seq, m.Root, m.Records
	return nil
}

func (s *secureStore) putManifest() error {
	root := computeRoot(s.records)
	s.root = root
	m := stateManifest{Seq: s.seq, Root: root, Records: s.records}
	plain, err := json.Marshal(m)
	if err != nil {
		return err
	}
	blob, err := s.sealRecord(manifestStoreKey, plain)
	if err != nil {
		return err
	}
	if err := s.base.Put(context.Background(), manifestStoreKey, blob); err != nil {
		return err
	}
	return s.publishHead()
}

func (s *secureStore) anchorMAC(seq uint64, root string) string {
	key, _ := hkdf.Key(sha256.New, s.wrap, nil, "sealed-vault-state-anchor/1", 32)
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "sealed-vault-state-head/1\n%d\n%s", seq, root)
	return hex.EncodeToString(m.Sum(nil))
}

func (s *secureStore) signHead() (signedHead, error) {
	return signedHead{Seq: s.seq, Root: s.root, Signature: s.anchorMAC(s.seq, s.root)}, nil
}

func (s *secureStore) verifyHead(raw []byte) (signedHead, error) {
	var h signedHead
	if err := json.Unmarshal(raw, &h); err != nil {
		return h, err
	}
	want := s.anchorMAC(h.Seq, h.Root)
	if !hmac.Equal([]byte(strings.ToLower(h.Signature)), []byte(want)) {
		return h, errors.New("state head authentication invalid")
	}
	return h, nil
}

func (s *secureStore) publishHead() error {
	if s.anchorURL == "" {
		return nil
	}
	h, err := s.signHead()
	if err != nil {
		return err
	}
	b, _ := json.Marshal(h)
	req, err := http.NewRequest(http.MethodPut, s.anchorURL, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("state anchor publish: %w", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("state anchor publish: status %d", resp.StatusCode)
	}
	return nil
}

func (s *secureStore) checkAnchorOnBoot() error {
	if s.anchorURL == "" {
		return nil
	}
	// Anchor URL may point at the head endpoint; boot fetch must verify the
	// signature with the vault signing key so a forged old head is refused.
	req, err := http.NewRequest(http.MethodGet, s.anchorURL, nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("state anchor unreachable at boot: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		if s.seq != 0 {
			return errors.New("state anchor has no head for a non-empty state")
		}
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("state anchor boot check: status %d", resp.StatusCode)
	}
	h, err := s.verifyHead(body)
	if err != nil {
		return fmt.Errorf("state anchor boot check: %w", err)
	}
	if s.seq == 0 && h.Seq > 0 {
		// Fresh/empty state (new instance or the receiver of a handoff) may
		// boot while the anchor still holds the previous instance's head; it
		// must pull a handoff or start empty before serving anything.
		return nil
	}
	if h.Seq != s.seq || h.Root != s.root {
		return fmt.Errorf("state anchor mismatch: vault seq %d != anchor seq %d (rollback refused)", s.seq, h.Seq)
	}
	return nil
}

func (s *secureStore) Get(ctx context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	meta, ok := s.records[key]
	if !ok {
		// A record the manifest does not know is not served, even if raw
		// plaintext bytes happen to exist on the disk.
		return nil, ErrNotFound
	}
	raw, err := s.base.Get(ctx, key)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("state record %s missing: %w", key, ErrIntegrity)
		}
		return nil, err
	}
	plain, err := s.openRecord(key, raw)
	if err != nil {
		return nil, fmt.Errorf("state record %s: %w", key, ErrIntegrity)
	}
	sum := sha256.Sum256(plain)
	if hex.EncodeToString(sum[:]) != meta.Hash {
		return nil, fmt.Errorf("state record %s: %w", key, ErrIntegrity)
	}
	return plain, nil
}

func (s *secureStore) Put(ctx context.Context, key string, value []byte) error {
	if s.frozen.Load() {
		return ErrFrozen
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	blob, err := s.sealRecord(key, value)
	if err != nil {
		return err
	}
	if err := s.base.Put(ctx, key, blob); err != nil {
		return err
	}
	sum := sha256.Sum256(value)
	s.seq++
	s.records[key] = recordMeta{Seq: s.seq, Hash: hex.EncodeToString(sum[:])}
	return s.putManifest()
}

// HasRecord reports whether the manifest lists a record name, so callers can
// tell "never existed" (ErrNotFound) from "deleted/damaged" (ErrIntegrity).
func (s *secureStore) HasRecord(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.records[name]
	return ok
}

// ListKeys returns every record name in the manifest (for handoff).
func (s *secureStore) ListKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.records))
	for k := range s.records {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *secureStore) Freeze()   { s.frozen.Store(true) }
func (s *secureStore) Unfreeze() { s.frozen.Store(false) }
func (s *secureStore) Frozen() bool { return s.frozen.Load() }

// Head returns the current sequence and root for the handoff/tests.
func (s *secureStore) Head() (uint64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seq, s.root
}
