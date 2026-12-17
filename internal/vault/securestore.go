package vault

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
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
	saveMu    sync.Mutex
	seq       uint64
	root      string
	prevRoot  string
	records   map[string]recordMeta
	pending   *pendingHead
	overlay   map[string][]byte
	anchorURL string
	client    *http.Client
	frozen    atomic.Bool
}

type recordMeta struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

type stateManifest struct {
	Seq      uint64                `json:"seq"`
	Root     string                `json:"root"`
	PrevRoot string                `json:"prev_root,omitempty"`
	Records  map[string]recordMeta `json:"records"`
}

// pendingHead is a head whose batch is on disk but not yet published to the
// anchor; old keeps the committed blobs the batch replaced so reads still see
// the committed state until the publish lands.
type pendingHead struct {
	seq     uint64
	root    string
	records map[string]recordMeta
	old     map[string][]byte
	deleted map[string]bool
}

type signedHead struct {
	Seq       uint64 `json:"seq"`
	Root      string `json:"root"`
	Signature string `json:"signature"`
}

var (
	ErrIntegrity = errors.New("vault: state record failed authentication")
	ErrFrozen    = errors.New("vault: state is frozen during handoff")
	ErrNotSaved  = errors.New("vault: active, not saved yet")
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
		base:      base,
		wrap:      wrap,
		records:   map[string]recordMeta{},
		overlay:   map[string][]byte{},
		client:    &http.Client{Timeout: 15 * time.Second},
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
	s.seq, s.root, s.prevRoot, s.records = m.Seq, m.Root, m.PrevRoot, m.Records
	return nil
}

func (s *secureStore) anchorMAC(seq uint64, root string) string {
	key, _ := hkdf.Key(sha256.New, s.wrap, nil, "sealed-vault-state-anchor/1", 32)
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "sealed-vault-state-head/1\n%d\n%s", seq, root)
	return hex.EncodeToString(m.Sum(nil))
}

func (s *secureStore) signHead(seq uint64, root string) (signedHead, error) {
	return signedHead{Seq: seq, Root: root, Signature: s.anchorMAC(seq, root)}, nil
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

func (s *secureStore) publishHead(seq uint64, root string) error {
	if s.anchorURL == "" {
		return nil
	}
	h, err := s.signHead(seq, root)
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
	if s.seq == 0 {
		// Empty state (fresh instance or handoff receiver): there is nothing to
		// compare yet and the previous instance's head was MACed under its own
		// measurement key. Boot is allowed; serving requires state first.
		return nil
	}
	h, err := s.verifyHead(body)
	if err != nil {
		return fmt.Errorf("state anchor boot check: %w", err)
	}
	if h.Seq == s.seq && h.Root == s.root {
		return nil
	}
	// The disk is exactly one committed save ahead of the anchored state and
	// says which root it was built from: the crash landed between the disk
	// batch and the publish. Accept it and publish; anything older or forked
	// still refuses.
	if s.seq == h.Seq+1 && s.prevRoot == h.Root {
		if err := s.publishHead(s.seq, s.root); err != nil {
			return fmt.Errorf("state anchor head publish: %w", err)
		}
		return nil
	}
	return fmt.Errorf("state anchor mismatch: vault seq %d != anchor seq %d (rollback refused)", s.seq, h.Seq)
}

func (s *secureStore) Get(ctx context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.overlay[key]; ok {
		return append([]byte(nil), v...), nil
	}
	meta, ok := s.records[key]
	if !ok {
		// A record the manifest does not know is not served, even if raw
		// plaintext bytes happen to exist on the disk.
		return nil, ErrNotFound
	}
	var raw []byte
	useOld := false
	if s.pending != nil {
		if s.pending.deleted[key] {
			useOld = true
		} else if p, touched := s.pending.records[key]; touched && p.Hash != meta.Hash {
			useOld = true
		}
	}
	if useOld {
		raw = s.pending.old[key]
		if raw == nil {
			return nil, fmt.Errorf("state record %s missing: %w", key, ErrIntegrity)
		}
	} else {
		var err error
		raw, err = s.base.Get(ctx, key)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil, fmt.Errorf("state record %s missing: %w", key, ErrIntegrity)
			}
			return nil, err
		}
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
	return s.PutBatch(ctx, []Entry{{Key: key, Value: value}})
}

func (s *secureStore) PutBatch(ctx context.Context, entries []Entry) error {
	return s.put(ctx, entries, false)
}

// PutRestricting applies a narrowing change (block, pause) in memory at once
// and saves it; if the save or publish fails the change stays active and
// ErrNotSaved is returned, and it is saved with the next successful commit.
func (s *secureStore) PutRestricting(ctx context.Context, entries []Entry) error {
	tagged := make([]Entry, len(entries))
	for i, e := range entries {
		e.Restricting = true
		tagged[i] = e
	}
	return s.put(ctx, tagged, true)
}

// put saves every changed entry and the new manifest as one batch, then
// publishes the head. Memory follows the committed state: an allowing entry
// only becomes visible after its head is published, and a head left
// unpublished (disk ahead of anchor) is re-published before any newer save.
// Restricting entries live in the overlay from the moment they arrive; any
// newer save for the same key overrides them.
func (s *secureStore) put(ctx context.Context, entries []Entry, restricting bool) error {
	if s.frozen.Load() {
		return ErrFrozen
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if restricting {
		s.mu.Lock()
		for _, e := range entries {
			s.overlay[e.Key] = append([]byte(nil), e.Value...)
		}
		s.mu.Unlock()
	}
	fail := func(err error) error {
		if restricting {
			return fmt.Errorf("%w: %v", ErrNotSaved, err)
		}
		return err
	}
	if err := s.resolvePending(); err != nil {
		return fail(err)
	}
	s.mu.Lock()
	requested := make(map[string]bool, len(entries))
	all := make([]Entry, 0, len(entries)+len(s.overlay))
	for _, e := range entries {
		requested[e.Key] = true
		all = append(all, e)
	}
	for k, v := range s.overlay {
		if requested[k] {
			continue
		}
		all = append(all, Entry{Key: k, Value: v, Restricting: true})
	}
	changed := make([]Entry, 0, len(all))
	for _, e := range all {
		if e.Delete {
			if _, exists := s.records[e.Key]; !exists {
				continue
			}
			changed = append(changed, e)
			continue
		}
		if s.unchanged(e.Key, e.Value) {
			continue
		}
		changed = append(changed, e)
	}
	if len(changed) == 0 {
		s.overlay = map[string][]byte{}
		s.mu.Unlock()
		return nil
	}
	seq := s.seq + 1
	records := make(map[string]recordMeta, len(s.records)+len(changed))
	for k, v := range s.records {
		records[k] = v
	}
	old := make(map[string][]byte, len(changed))
	deleted := map[string]bool{}
	batch := make([]Entry, 0, len(changed)+1)
	for _, e := range changed {
		if _, ok := old[e.Key]; !ok {
			raw, err := s.base.Get(ctx, e.Key)
			if err != nil {
				raw = nil
			}
			old[e.Key] = raw
		}
		if e.Delete {
			delete(records, e.Key)
			deleted[e.Key] = true
			batch = append(batch, Entry{Key: e.Key, Delete: true, Restricting: restricting})
			continue
		}
		blob, err := s.sealRecord(e.Key, e.Value)
		if err != nil {
			s.mu.Unlock()
			return fail(err)
		}
		sum := sha256.Sum256(e.Value)
		records[e.Key] = recordMeta{Seq: seq, Hash: hex.EncodeToString(sum[:])}
		batch = append(batch, Entry{Key: e.Key, Value: blob, Restricting: restricting})
	}
	root := computeRoot(records)
	m := stateManifest{Seq: seq, Root: root, PrevRoot: s.root, Records: records}
	plain, err := json.Marshal(m)
	if err != nil {
		s.mu.Unlock()
		return fail(err)
	}
	mb, err := s.sealRecord(manifestStoreKey, plain)
	if err != nil {
		s.mu.Unlock()
		return fail(err)
	}
	batch = append(batch, Entry{Key: manifestStoreKey, Value: mb, Restricting: restricting})
	if rs, ok := s.base.(interface{ setReserve(int64) }); ok {
		rs.setReserve(2 * int64(len(mb)))
	}
	if err := s.base.PutBatch(ctx, batch); err != nil {
		s.mu.Unlock()
		return fail(err)
	}
	s.pending = &pendingHead{seq: seq, root: root, records: records, old: old, deleted: deleted}
	s.mu.Unlock()
	if err := s.publishHead(seq, root); err != nil {
		return fail(err)
	}
	s.mu.Lock()
	s.commitPendingLocked()
	s.overlay = map[string][]byte{}
	s.mu.Unlock()
	return nil
}

func (s *secureStore) resolvePending() error {
	s.mu.Lock()
	if s.pending == nil {
		s.mu.Unlock()
		return nil
	}
	seq, root := s.pending.seq, s.pending.root
	s.mu.Unlock()
	if err := s.publishHead(seq, root); err != nil {
		return err
	}
	s.mu.Lock()
	s.commitPendingLocked()
	s.mu.Unlock()
	return nil
}

func (s *secureStore) commitPendingLocked() {
	s.seq = s.pending.seq
	s.root = s.pending.root
	s.records = s.pending.records
	s.pending = nil
}

func (s *secureStore) diskUsage() (used, capacity int64, full, failed, ok bool) {
	type statser interface {
		stats() (int64, int64, bool, bool)
	}
	if st, k := s.base.(statser); k {
		u, c, f, bad := st.stats()
		return u, c, f, bad, true
	}
	return 0, 0, false, false, false
}

// unchanged reports whether the committed manifest already holds this exact
// value and the stored record still opens to it.
func (s *secureStore) unchanged(key string, value []byte) bool {
	meta, ok := s.records[key]
	if !ok {
		return false
	}
	sum := sha256.Sum256(value)
	hash := hex.EncodeToString(sum[:])
	if hash != meta.Hash {
		return false
	}
	raw, err := s.base.Get(context.Background(), key)
	if err != nil {
		return false
	}
	plain, err := s.openRecord(key, raw)
	if err != nil {
		return false
	}
	got := sha256.Sum256(plain)
	return hex.EncodeToString(got[:]) == hash
}

// HasRecord reports whether the manifest lists a record name, so callers can
// tell "never existed" (ErrNotFound) from "deleted/damaged" (ErrIntegrity).
func (s *secureStore) HasRecord(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.overlay[name]; ok {
		return true
	}
	_, ok := s.records[name]
	return ok
}

// ListKeys returns every record name in the manifest (for handoff).
func (s *secureStore) ListKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := make(map[string]bool, len(s.records)+len(s.overlay))
	out := make([]string, 0, len(s.records)+len(s.overlay))
	for k := range s.records {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for k := range s.overlay {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func (s *secureStore) Freeze()      { s.frozen.Store(true) }
func (s *secureStore) Unfreeze()    { s.frozen.Store(false) }
func (s *secureStore) Frozen() bool { return s.frozen.Load() }

// Head returns the current sequence and root for the handoff/tests.
func (s *secureStore) Head() (uint64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seq, s.root
}
