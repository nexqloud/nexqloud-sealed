package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

const testWrapKey = "01234567890123456789012345678901"

type fakeAnchor struct {
	mu   sync.Mutex
	head []byte
	fail bool
	drop bool
	puts []string
	srv  *httptest.Server
}

func newFakeAnchor(t *testing.T) *fakeAnchor {
	t.Helper()
	a := &fakeAnchor{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			body, _ := io.ReadAll(r.Body)
			a.mu.Lock()
			a.puts = append(a.puts, string(body))
			if a.fail {
				a.mu.Unlock()
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			a.head = body
			drop := a.drop
			a.mu.Unlock()
			if drop {
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						conn.Close()
						return
					}
				}
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		a.mu.Lock()
		head := a.head
		a.mu.Unlock()
		if head == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(head)
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *fakeAnchor) setFail(fail bool) {
	a.mu.Lock()
	a.fail = fail
	a.mu.Unlock()
}

func (a *fakeAnchor) setDrop(drop bool) {
	a.mu.Lock()
	a.drop = drop
	a.mu.Unlock()
}

func (a *fakeAnchor) setRawHead(b []byte) {
	a.mu.Lock()
	a.head = append([]byte(nil), b...)
	a.mu.Unlock()
}

func (a *fakeAnchor) headBytes() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]byte(nil), a.head...)
}

func (a *fakeAnchor) putBodies() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.puts...)
}

func openSecureDisk(t *testing.T, path string, wrap []byte) (*blockStore, *secureStore) {
	t.Helper()
	bs, err := newBlockStore(path)
	if err != nil {
		t.Fatal(err)
	}
	sec, err := newSecureStore(bs, wrap)
	if err != nil {
		bs.Close()
		t.Fatal(err)
	}
	return bs, sec
}

func headJSON(t *testing.T, wrap []byte, seq uint64, root string) []byte {
	t.Helper()
	h, err := (&secureStore{wrap: wrap}).signHead(seq, root)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBatchCutAtEveryByte(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	dir := t.TempDir()
	disk := filepath.Join(dir, "state.bin")
	_, s := openSecureDisk(t, disk, wrap)
	if err := s.Put(ctx, "k1", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "k2", []byte("two")); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(disk)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutBatch(ctx, []Entry{
		{Key: "k1", Value: []byte("ONE!")},
		{Key: "k3", Value: []byte("three")},
		{Key: "k2", Value: []byte("TWO!")},
	}); err != nil {
		t.Fatal(err)
	}
	newBytes, err := os.ReadFile(disk)
	if err != nil {
		t.Fatal(err)
	}
	if len(newBytes) <= len(old) {
		t.Fatal("batch did not grow the disk")
	}
	cut := newBytes[len(old):]
	seenOld, seenNew := false, false
	for k := 0; k <= len(cut); k++ {
		p := filepath.Join(dir, fmt.Sprintf("cut-%d.bin", k))
		if err := os.WriteFile(p, append(append([]byte(nil), old...), cut[:k]...), 0o600); err != nil {
			t.Fatal(err)
		}
		_, sc := openSecureDisk(t, p, wrap)
		v1, e1 := sc.Get(ctx, "k1")
		v2, e2 := sc.Get(ctx, "k2")
		v3, e3 := sc.Get(ctx, "k3")
		for _, e := range []error{e1, e2, e3} {
			if e != nil && !errors.Is(e, ErrNotFound) {
				t.Fatalf("cut %d: %v", k, e)
			}
		}
		switch {
		case string(v1) == "ONE!" && string(v2) == "TWO!" && string(v3) == "three":
			seenNew = true
		case string(v1) == "one" && string(v2) == "two" && errors.Is(e3, ErrNotFound):
			seenOld = true
		default:
			t.Fatalf("cut %d: mixed state k1=%q(%v) k2=%q(%v) k3=%q(%v)", k, v1, e1, v2, e2, v3, e3)
		}
	}
	if !seenOld || !seenNew {
		t.Fatalf("cut loop saw old=%v new=%v", seenOld, seenNew)
	}
}

func TestOverwriteBatchCutKeepsOldValueOrNewValue(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	dir := t.TempDir()
	disk := filepath.Join(dir, "state.bin")
	_, s := openSecureDisk(t, disk, wrap)
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(disk)
	if err := s.Put(ctx, "a", []byte("two")); err != nil {
		t.Fatal(err)
	}
	newBytes, _ := os.ReadFile(disk)
	cut := newBytes[len(old):]
	seenOld, seenNew := false, false
	for k := 0; k <= len(cut); k++ {
		p := filepath.Join(dir, fmt.Sprintf("overwrite-%d.bin", k))
		if err := os.WriteFile(p, append(append([]byte(nil), old...), cut[:k]...), 0o600); err != nil {
			t.Fatal(err)
		}
		_, sc := openSecureDisk(t, p, wrap)
		v, err := sc.Get(ctx, "a")
		if err != nil {
			t.Fatalf("cut %d: overwritten key unreadable: %v", k, err)
		}
		switch string(v) {
		case "one":
			seenOld = true
		case "two":
			seenNew = true
		default:
			t.Fatalf("cut %d: value %q", k, v)
		}
	}
	if !seenOld || !seenNew {
		t.Fatalf("cut loop saw old=%v new=%v", seenOld, seenNew)
	}
}

func TestUnchangedSaveWritesNothing(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	bs, s := openSecureDisk(t, filepath.Join(t.TempDir(), "state.bin"), wrap)
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	end := bs.end
	seq, _ := s.Head()
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if bs.end != end {
		t.Fatalf("unchanged save appended %d bytes", bs.end-end)
	}
	if got, _ := s.Head(); got != seq {
		t.Fatalf("unchanged save advanced seq %d -> %d", seq, got)
	}
	if err := s.Put(ctx, "a", []byte("two")); err != nil {
		t.Fatal(err)
	}
	if bs.end <= end {
		t.Fatal("changed save did not append")
	}
}

func TestDamagedOrMissingRecordIsRewritten(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	base := newMemStore()
	s, err := newSecureStore(base, wrap)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	raw, _ := base.Get(ctx, "a")
	raw[len(raw)-1] ^= 0xff
	_ = base.Put(ctx, "a", raw)
	if _, err := s.Get(ctx, "a"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("damaged record read err = %v, want integrity", err)
	}
	seq1, _ := s.Head()
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Get(ctx, "a"); err != nil || string(v) != "one" {
		t.Fatalf("after rewrite got %q, %v", v, err)
	}
	if seq2, _ := s.Head(); seq2 != seq1+1 {
		t.Fatalf("damaged rewrite seq = %d, want %d", seq2, seq1+1)
	}
	base.mu.Lock()
	delete(base.m, "a")
	base.mu.Unlock()
	if _, err := s.Get(ctx, "a"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("missing record read err = %v, want integrity", err)
	}
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Get(ctx, "a"); err != nil || string(v) != "one" {
		t.Fatalf("after missing rewrite got %q, %v", v, err)
	}
	if seq3, _ := s.Head(); seq3 != seq1+2 {
		t.Fatalf("missing rewrite seq = %d, want %d", seq3, seq1+2)
	}
}

type failingPutStore struct {
	Store
	mu   sync.Mutex
	fail bool
}

func (f *failingPutStore) PutBatch(ctx context.Context, entries []Entry) error {
	f.mu.Lock()
	fail := f.fail
	f.mu.Unlock()
	if fail {
		return errors.New("disk down")
	}
	return f.Store.PutBatch(ctx, entries)
}

func TestRetryAfterFailedDiskWriteIsNotSkipped(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	base := &failingPutStore{Store: newMemStore()}
	s, err := newSecureStore(base, wrap)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	base.fail = true
	if err := s.Put(ctx, "a", []byte("two")); err == nil {
		t.Fatal("expected disk failure")
	}
	if v, err := s.Get(ctx, "a"); err != nil || string(v) != "one" {
		t.Fatalf("failed save changed state: %q, %v", v, err)
	}
	base.fail = false
	if err := s.Put(ctx, "a", []byte("two")); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Get(ctx, "a"); err != nil || string(v) != "two" {
		t.Fatalf("retry got %q, %v", v, err)
	}
	if seq, _ := s.Head(); seq != 2 {
		t.Fatalf("seq after retry = %d, want 2", seq)
	}
}

func TestPublishFailureHoldsPendingHead(t *testing.T) {
	anchor := newFakeAnchor(t)
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	bs, s := openSecureDisk(t, filepath.Join(t.TempDir(), "state.bin"), wrap)
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	anchor.setFail(true)
	if err := s.Put(ctx, "a", []byte("two")); err == nil {
		t.Fatal("expected publish failure")
	}
	if seq, _ := s.Head(); seq != 1 {
		t.Fatalf("failed publish advanced committed seq to %d", seq)
	}
	if v, err := s.Get(ctx, "a"); err != nil || string(v) != "one" {
		t.Fatalf("failed publish changed read: %q, %v", v, err)
	}
	end := bs.end
	if err := s.Put(ctx, "b", []byte("bee")); err == nil {
		t.Fatal("new write must fail while the pending head is unpublished")
	}
	if bs.end != end {
		t.Fatal("new batch appended while pending head unresolved")
	}
	anchor.setFail(false)
	if err := s.Put(ctx, "c", []byte("cee")); err != nil {
		t.Fatal(err)
	}
	seq, _ := s.Head()
	if seq != 3 {
		t.Fatalf("seq after recovery = %d, want 3", seq)
	}
	if v, err := s.Get(ctx, "a"); err != nil || string(v) != "two" {
		t.Fatalf("a after recovery = %q, %v", v, err)
	}
	if _, err := s.Get(ctx, "b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("b should not exist, err = %v", err)
	}
	if v, err := s.Get(ctx, "c"); err != nil || string(v) != "cee" {
		t.Fatalf("c after recovery = %q, %v", v, err)
	}
	var h signedHead
	if err := json.Unmarshal(anchor.headBytes(), &h); err != nil {
		t.Fatal(err)
	}
	_, root := s.Head()
	if h.Seq != seq || h.Root != root {
		t.Fatalf("anchor head %d/%s != vault %d/%s", h.Seq, h.Root, seq, root)
	}
}

func TestPublishTimeoutArrivedThenDifferentWrite(t *testing.T) {
	anchor := newFakeAnchor(t)
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	_, s := openSecureDisk(t, filepath.Join(t.TempDir(), "state.bin"), wrap)
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	anchor.setDrop(true)
	if err := s.Put(ctx, "a", []byte("two")); err == nil {
		t.Fatal("expected publish timeout")
	}
	if v, err := s.Get(ctx, "a"); err != nil || string(v) != "one" {
		t.Fatalf("lost publish changed read: %q, %v", v, err)
	}
	anchor.setDrop(false)
	if err := s.Put(ctx, "b", []byte("bee")); err != nil {
		t.Fatal(err)
	}
	puts := anchor.putBodies()
	if len(puts) != 4 {
		t.Fatalf("anchor saw %d puts, want 4", len(puts))
	}
	if puts[2] != puts[1] {
		t.Fatalf("pending head not republished before the next save:\n%s\n%s", puts[1], puts[2])
	}
	if puts[3] == puts[2] {
		t.Fatal("next save published the same head")
	}
	seq, root := s.Head()
	var h signedHead
	if err := json.Unmarshal(anchor.headBytes(), &h); err != nil {
		t.Fatal(err)
	}
	if h.Seq != 3 || h.Seq != seq || h.Root != root {
		t.Fatalf("final head %d/%s, vault %d/%s", h.Seq, h.Root, seq, root)
	}
	if v, _ := s.Get(ctx, "a"); string(v) != "two" {
		t.Fatalf("a = %q, want two", v)
	}
	if v, _ := s.Get(ctx, "b"); string(v) != "bee" {
		t.Fatalf("b = %q, want bee", v)
	}
}

func TestBootOneAheadIsAcceptedAndPublished(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	disk := filepath.Join(t.TempDir(), "state.bin")
	bs, s := openSecureDisk(t, disk, wrap)
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	seq1, root1 := s.Head()
	if err := s.Put(ctx, "a", []byte("two")); err != nil {
		t.Fatal(err)
	}
	bs.Close()
	anchor := newFakeAnchor(t)
	anchor.setRawHead(headJSON(t, wrap, seq1, root1))
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
	_, s2 := openSecureDisk(t, disk, wrap)
	seq2, root2 := s2.Head()
	if seq2 != seq1+1 {
		t.Fatalf("seq after boot = %d, want %d", seq2, seq1+1)
	}
	var h signedHead
	if err := json.Unmarshal(anchor.headBytes(), &h); err != nil {
		t.Fatal(err)
	}
	if h.Seq != seq2 || h.Root != root2 {
		t.Fatalf("boot did not publish the disk head: anchor %d/%s disk %d/%s", h.Seq, h.Root, seq2, root2)
	}
}

func TestBootAfterFailedPublishRecovers(t *testing.T) {
	anchor := newFakeAnchor(t)
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	disk := filepath.Join(t.TempDir(), "state.bin")
	bs, s := openSecureDisk(t, disk, wrap)
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	anchor.setFail(true)
	if err := s.Put(ctx, "a", []byte("two")); err == nil {
		t.Fatal("expected publish failure")
	}
	bs.Close()
	anchor.setFail(false)
	_, s2 := openSecureDisk(t, disk, wrap)
	if v, err := s2.Get(ctx, "a"); err != nil || string(v) != "two" {
		t.Fatalf("recovered value = %q, %v", v, err)
	}
	seq, root := s2.Head()
	var h signedHead
	if err := json.Unmarshal(anchor.headBytes(), &h); err != nil {
		t.Fatal(err)
	}
	if h.Seq != seq || h.Root != root {
		t.Fatalf("anchor %d/%s, vault %d/%s", h.Seq, h.Root, seq, root)
	}
}

func buildDisk(t *testing.T, path string, wrap []byte, puts ...Entry) string {
	t.Helper()
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	bs, s := openSecureDisk(t, path, wrap)
	ctx := context.Background()
	for _, e := range puts {
		if err := s.Put(ctx, e.Key, e.Value); err != nil {
			t.Fatal(err)
		}
	}
	_, root := s.Head()
	seq, _ := s.Head()
	_ = seq
	bs.Close()
	return root
}

func TestBootRefusesMismatchCases(t *testing.T) {
	wrap := []byte(testWrapKey)
	ctx := context.Background()

	t.Run("behind", func(t *testing.T) {
		disk := filepath.Join(t.TempDir(), "state.bin")
		buildDisk(t, disk, wrap, Entry{Key: "a", Value: []byte("one")})
		anchor := newFakeAnchor(t)
		anchor.setRawHead(headJSON(t, wrap, 2, "not-the-disk-root"))
		t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
		if _, err := newSecureStore(mustBlock(t, disk), wrap); err == nil {
			t.Fatal("disk behind the anchor must be refused")
		}
	})

	t.Run("same seq other root", func(t *testing.T) {
		disk := filepath.Join(t.TempDir(), "state.bin")
		buildDisk(t, disk, wrap, Entry{Key: "a", Value: []byte("one")}, Entry{Key: "b", Value: []byte("two")})
		anchor := newFakeAnchor(t)
		anchor.setRawHead(headJSON(t, wrap, 2, "a-different-root"))
		t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
		if _, err := newSecureStore(mustBlock(t, disk), wrap); err == nil {
			t.Fatal("same seq with another root must be refused")
		}
	})

	t.Run("two ahead", func(t *testing.T) {
		disk := filepath.Join(t.TempDir(), "state.bin")
		t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
		bs, s := openSecureDisk(t, disk, wrap)
		if err := s.Put(ctx, "a", []byte("one")); err != nil {
			t.Fatal(err)
		}
		seq1, root1 := s.Head()
		if err := s.Put(ctx, "b", []byte("two")); err != nil {
			t.Fatal(err)
		}
		if err := s.Put(ctx, "c", []byte("three")); err != nil {
			t.Fatal(err)
		}
		bs.Close()
		anchor := newFakeAnchor(t)
		anchor.setRawHead(headJSON(t, wrap, seq1, root1))
		t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
		if _, err := newSecureStore(mustBlock(t, disk), wrap); err == nil {
			t.Fatal("disk two ahead of the anchor must be refused")
		}
	})

	t.Run("wrong prev root", func(t *testing.T) {
		dir := t.TempDir()
		d1 := filepath.Join(dir, "d1.bin")
		root1 := buildDisk(t, d1, wrap, Entry{Key: "a", Value: []byte("one")})
		d2 := filepath.Join(dir, "d2.bin")
		buildDisk(t, d2, wrap, Entry{Key: "x", Value: []byte("ex")}, Entry{Key: "y", Value: []byte("why")})
		anchor := newFakeAnchor(t)
		anchor.setRawHead(headJSON(t, wrap, 1, root1))
		t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
		if _, err := newSecureStore(mustBlock(t, d2), wrap); err == nil {
			t.Fatal("one ahead built from a different root must be refused")
		}
	})

	t.Run("bad MAC", func(t *testing.T) {
		disk := filepath.Join(t.TempDir(), "state.bin")
		root1 := buildDisk(t, disk, wrap, Entry{Key: "a", Value: []byte("one")})
		good := headJSON(t, wrap, 1, root1)
		var h signedHead
		_ = json.Unmarshal(good, &h)
		h.Signature = "00" + h.Signature[2:]
		bad, _ := json.Marshal(h)
		anchor := newFakeAnchor(t)
		anchor.setRawHead(bad)
		t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
		if _, err := newSecureStore(mustBlock(t, disk), wrap); err == nil {
			t.Fatal("a head with a bad MAC must be refused")
		}
	})

	t.Run("forks from the same anchored head", func(t *testing.T) {
		dir := t.TempDir()
		base := filepath.Join(dir, "base.bin")
		t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
		bs, s := openSecureDisk(t, base, wrap)
		if err := s.Put(ctx, "base", []byte("zero")); err != nil {
			t.Fatal(err)
		}
		seq1, root1 := s.Head()
		bs.Close()
		raw, err := os.ReadFile(base)
		if err != nil {
			t.Fatal(err)
		}
		forkA := filepath.Join(dir, "forkA.bin")
		forkB := filepath.Join(dir, "forkB.bin")
		for _, p := range []string{forkA, forkB} {
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		ba, sa := openSecureDisk(t, forkA, wrap)
		if err := sa.Put(ctx, "x", []byte("ex")); err != nil {
			t.Fatal(err)
		}
		ba.Close()
		bb, sb := openSecureDisk(t, forkB, wrap)
		if err := sb.Put(ctx, "y", []byte("why")); err != nil {
			t.Fatal(err)
		}
		bb.Close()
		anchor := newFakeAnchor(t)
		anchor.setRawHead(headJSON(t, wrap, seq1, root1))
		t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
		// First fork boots and publishes its head.
		if _, err := newSecureStore(mustBlock(t, forkA), wrap); err != nil {
			t.Fatalf("first fork should boot: %v", err)
		}
		// The other fork has the same seq as the anchor now and a different root.
		if _, err := newSecureStore(mustBlock(t, forkB), wrap); err == nil {
			t.Fatal("second fork from the same anchored head must be refused")
		}
	})
}

func mustBlock(t *testing.T, path string) *blockStore {
	t.Helper()
	bs, err := newBlockStore(path)
	if err != nil {
		t.Fatal(err)
	}
	return bs
}

func TestPauseIsOneBatch(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	disk := filepath.Join(t.TempDir(), "state.bin")
	t.Setenv("NEXQLOUD_STATE_DEV", disk)
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const keyID = "key_pause000000001"
	allow := "rules:\n  - service: \"*\"\n    decision: allow\n"
	deny := "rules:\n  - service: \"*\"\n    decision: deny\n"
	if err := v.store.Put(ctx, keyOwnerKey(keyID), []byte("acct1")); err != nil {
		t.Fatal(err)
	}
	if err := v.store.Put(ctx, rulesStoreKey(keyID), []byte(allow)); err != nil {
		t.Fatal(err)
	}
	wrap := v.store.(*secureStore).wrap
	old, err := os.ReadFile(disk)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.SetPausedRule(ctx, keyID, []byte(deny)); err != nil {
		t.Fatal(err)
	}
	newBytes, err := os.ReadFile(disk)
	if err != nil {
		t.Fatal(err)
	}
	cut := newBytes[len(old):]
	seenOld, seenNew := false, false
	for k := 0; k <= len(cut); k++ {
		p := filepath.Join(t.TempDir(), fmt.Sprintf("pause-%d.bin", k))
		if err := os.WriteFile(p, append(append([]byte(nil), old...), cut[:k]...), 0o600); err != nil {
			t.Fatal(err)
		}
		bs := mustBlock(t, p)
		sc, err := newSecureStore(bs, wrap)
		if err != nil {
			t.Fatal(err)
		}
		rule, _ := sc.Get(ctx, rulesStoreKey(keyID))
		marker, merr := sc.Get(ctx, pauseMarkerKey(keyID))
		switch {
		case string(rule) == allow && errors.Is(merr, ErrNotFound):
			seenOld = true
		case string(rule) == deny && merr == nil && string(marker) == "1":
			seenNew = true
		default:
			t.Fatalf("cut %d: mixed pause state rule=%q marker=%q(%v)", k, rule, marker, merr)
		}
	}
	if !seenOld || !seenNew {
		t.Fatalf("cut loop saw old=%v new=%v", seenOld, seenNew)
	}
}

func TestSealKeyLockedIsOneBatch(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	disk := filepath.Join(t.TempDir(), "state.bin")
	t.Setenv("NEXQLOUD_STATE_DEV", disk)
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := v.loadOrCreateSeed("acct1"); err != nil {
		t.Fatal(err)
	}
	env := testEnvelope(t, v, "acct1", "api.stripe.com", "sk_test_value", func(p *SealedKeyPayload) {
		p.Rules = "rules:\n  - service: \"*\"\n    decision: allow\n"
	})
	wrap := v.store.(*secureStore).wrap
	old, err := os.ReadFile(disk)
	if err != nil {
		t.Fatal(err)
	}
	keyID, _, _, err := v.SealKeyLocked("acct1", "api.stripe.com", env, "")
	if err != nil {
		t.Fatal(err)
	}
	newBytes, err := os.ReadFile(disk)
	if err != nil {
		t.Fatal(err)
	}
	cut := newBytes[len(old):]
	keys := []string{
		boxStoreKey("acct1", "api.stripe.com"),
		keyOwnerKey(keyID),
		rulesStoreKey(keyID),
		"rulever:" + keyID,
		gatedHostsKey,
	}
	seenOld, seenNew := false, false
	for k := 0; k <= len(cut); k++ {
		p := filepath.Join(t.TempDir(), fmt.Sprintf("seal-%d.bin", k))
		if err := os.WriteFile(p, append(append([]byte(nil), old...), cut[:k]...), 0o600); err != nil {
			t.Fatal(err)
		}
		bs := mustBlock(t, p)
		sc, err := newSecureStore(bs, wrap)
		if err != nil {
			t.Fatal(err)
		}
		present := 0
		for _, key := range keys {
			_, err := sc.Get(ctx, key)
			if err == nil {
				present++
			} else if !errors.Is(err, ErrNotFound) {
				t.Fatalf("cut %d: %s: %v", k, key, err)
			}
		}
		switch present {
		case 0:
			seenOld = true
		case len(keys):
			seenNew = true
		default:
			t.Fatalf("cut %d: partial SealKeyLocked commit, %d/%d records", k, present, len(keys))
		}
	}
	if !seenOld || !seenNew {
		t.Fatalf("cut loop saw old=%v new=%v", seenOld, seenNew)
	}
}

func TestParallelSaves(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	disk := filepath.Join(t.TempDir(), "state.bin")
	bs, s := openSecureDisk(t, disk, wrap)
	const workers, each = 8, 20
	var wg sync.WaitGroup
	errs := make(chan error, workers*each)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				key := fmt.Sprintf("k-%d-%d", w, i)
				val := fmt.Sprintf("v-%d-%d", w, i)
				if err := s.Put(ctx, key, []byte(val)); err != nil {
					errs <- err
					return
				}
				if got, err := s.Get(ctx, key); err != nil || string(got) != val {
					errs <- fmt.Errorf("%s read back %q, %v", key, got, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	seq, _ := s.Head()
	if seq != workers*each {
		t.Fatalf("seq = %d, want %d", seq, workers*each)
	}
	bs.Close()
	bs2 := mustBlock(t, disk)
	s2, err := newSecureStore(bs2, wrap)
	if err != nil {
		t.Fatal(err)
	}
	for w := 0; w < workers; w++ {
		for i := 0; i < each; i++ {
			key := fmt.Sprintf("k-%d-%d", w, i)
			want := fmt.Sprintf("v-%d-%d", w, i)
			if got, err := s2.Get(ctx, key); err != nil || string(got) != want {
				t.Fatalf("reopened %s = %q, %v", key, got, err)
			}
		}
	}
}
