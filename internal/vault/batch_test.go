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
	"time"
)

const testWrapKey = "01234567890123456789012345678901"
const testDiskSize = 4 << 20

type fakeAnchor struct {
	mu      sync.Mutex
	head    []byte
	fail    bool
	drop    bool
	puts    []string
	block   chan struct{}
	entered chan struct{}
	srv     *httptest.Server
}

func newFakeAnchor(t *testing.T) *fakeAnchor {
	t.Helper()
	a := &fakeAnchor{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			body, _ := io.ReadAll(r.Body)
			a.mu.Lock()
			block, entered := a.block, a.entered
			a.mu.Unlock()
			if block != nil {
				entered <- struct{}{}
				<-block
			}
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

func (a *fakeAnchor) setHang() (block, entered chan struct{}) {
	a.mu.Lock()
	a.block = make(chan struct{})
	a.entered = make(chan struct{}, 1)
	block, entered = a.block, a.entered
	a.mu.Unlock()
	return block, entered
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

func preallocFile(t *testing.T, path string, size int64) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func openSecureDiskSize(t *testing.T, path string, size int64, wrap []byte) (*blockStore, *secureStore) {
	t.Helper()
	if st, err := os.Stat(path); err != nil || st.Size() == 0 {
		preallocFile(t, path, size)
	}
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

func openSecureDisk(t *testing.T, path string, wrap []byte) (*blockStore, *secureStore) {
	return openSecureDiskSize(t, path, testDiskSize, wrap)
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

func mustBlock(t *testing.T, path string) *blockStore {
	t.Helper()
	bs, err := newBlockStore(path)
	if err != nil {
		t.Fatal(err)
	}
	return bs
}

func slotForGen(gen uint64) int64 {
	if gen%2 == 1 {
		return slot1
	}
	return slot0
}

func halve(size int64) (halfOff [2]int64, halfSize int64) {
	halfSize = (size - headersBytes) / 2
	return [2]int64{headersBytes, headersBytes + halfSize}, halfSize
}

func superblocksIn(t *testing.T, full []byte) []superblock {
	t.Helper()
	var out []superblock
	for _, off := range []int64{slot0, slot1} {
		if sb, ok := decodeSuperblock(full[off : off+superSize]); ok && sb.gen != 0 {
			out = append(out, sb)
		}
	}
	if len(out) == 2 && out[0].gen < out[1].gen {
		out[0], out[1] = out[1], out[0]
	}
	return out
}

type crashOp struct {
	off  int64
	data []byte
}

func saveOps(t *testing.T, oldFull, newFull []byte) []crashOp {
	t.Helper()
	oldSBs := superblocksIn(t, oldFull)
	newSBs := superblocksIn(t, newFull)
	if len(oldSBs) < 1 || len(newSBs) < 2 {
		t.Fatalf("cannot derive write ops: old sbs=%d new sbs=%d", len(oldSBs), len(newSBs))
	}
	oldSB := oldSBs[0]
	sb1 := newSBs[len(newSBs)-1]
	sb2 := superblock{}
	hasSB2 := false
	for _, sb := range newSBs {
		if sb.gen == oldSB.gen+1 {
			sb1 = sb
			hasSB2 = true
		}
	}
	if !hasSB2 {
		t.Fatalf("no superblock after old gen %d", oldSB.gen)
	}
	ops := []crashOp{{off: oldSB.end, data: newFull[oldSB.end:sb1.end]}}
	sb1Bytes := newFull[slotForGen(sb1.gen) : slotForGen(sb1.gen)+superSize]
	ops = append(ops, crashOp{off: slotForGen(sb1.gen), data: sb1Bytes})
	for _, sb := range newSBs {
		if sb.gen == sb1.gen+1 {
			sb2 = sb
		}
	}
	if sb2.gen != 0 {
		halfOff, _ := halve(int64(len(oldFull)))
		ops = append(ops, crashOp{off: halfOff[sb2.half], data: newFull[halfOff[sb2.half]:sb2.end]})
		ops = append(ops, crashOp{off: slotForGen(sb2.gen), data: newFull[slotForGen(sb2.gen) : slotForGen(sb2.gen)+superSize]})
	}
	for _, op := range ops {
		if len(op.data) == 0 {
			t.Fatalf("empty write op at %d", op.off)
		}
	}
	return ops
}

func crashImage(base []byte, ops []crashOp, cut int, mode string, filler []byte) []byte {
	img := append([]byte(nil), base...)
	written := 0
	for _, op := range ops {
		if written >= cut {
			break
		}
		n := len(op.data)
		if written+n <= cut {
			copy(img[op.off:], op.data)
			written += n
			continue
		}
		take := cut - written
		copy(img[op.off:], op.data[:take])
		switch mode {
		case "random":
			for j := take; j < n; j++ {
				img[op.off+int64(j)] = byte(0x5a ^ j*31)
			}
		case "oldbatches":
			for j := take; j < n; j++ {
				img[op.off+int64(j)] = filler[j%len(filler)]
			}
		}
		written = cut
	}
	return img
}

func cutTouchesSuperblock(ops []crashOp, cut int) bool {
	written := 0
	for _, op := range ops {
		if cut >= written && cut <= written+len(op.data) {
			return op.off == slot0 || op.off == slot1
		}
		written += len(op.data)
	}
	return false
}

func totalOps(ops []crashOp) int {
	n := 0
	for _, op := range ops {
		n += len(op.data)
	}
	return n
}

func writeImage(t *testing.T, dir, name string, img []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, img, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func oldFiller(full []byte) []byte {
	return append([]byte(nil), full[headersBytes:headersBytes+64]...)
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
	oldFull, err := os.ReadFile(disk)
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
	newFull, err := os.ReadFile(disk)
	if err != nil {
		t.Fatal(err)
	}
	ops := saveOps(t, oldFull, newFull)
	filler := oldFiller(oldFull)
	seenOld, seenNew := false, false
	for _, mode := range []string{"zero", "oldbatches", "random"} {
		for cut := 0; cut <= totalOps(ops); cut++ {
			img := crashImage(oldFull, ops, cut, mode, filler)
			p := writeImage(t, dir, fmt.Sprintf("cut-%s-%d.bin", mode, cut), img)
			_, sc := openSecureDisk(t, p, wrap)
			v1, e1 := sc.Get(ctx, "k1")
			v2, e2 := sc.Get(ctx, "k2")
			v3, e3 := sc.Get(ctx, "k3")
			for _, e := range []error{e1, e2, e3} {
				if e != nil && !errors.Is(e, ErrNotFound) {
					t.Fatalf("%s cut %d: %v", mode, cut, e)
				}
			}
			switch {
			case string(v1) == "ONE!" && string(v2) == "TWO!" && string(v3) == "three":
				seenNew = true
			case string(v1) == "one" && string(v2) == "two" && errors.Is(e3, ErrNotFound):
				seenOld = true
			default:
				t.Fatalf("%s cut %d: mixed state k1=%q(%v) k2=%q(%v) k3=%q(%v)", mode, cut, v1, e1, v2, e2, v3, e3)
			}
		}
	}
	if !seenOld || !seenNew {
		t.Fatalf("cut loop saw old=%v new=%v", seenOld, seenNew)
	}
}

func TestCorruptCommittedBatchRefused(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	wrap := []byte(testWrapKey)
	disk := filepath.Join(t.TempDir(), "state.bin")
	_, s := openSecureDisk(t, disk, wrap)
	if err := s.Put(context.Background(), "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	full, _ := os.ReadFile(disk)
	raw := append([]byte(nil), full...)
	sbs := superblocksIn(t, raw)
	sb := sbs[0]
	idx := -1
	for i := sb.start; i+4 < sb.end; i++ {
		if string(raw[i:i+4]) == batchMagic {
			idx = int(i)
			break
		}
	}
	if idx < 0 {
		t.Fatal("batch not found")
	}
	// Flip a byte inside the batch payload; the superblock still commits to it.
	raw[idx+batchHeader+entryHeader+len("a")] ^= 0xff
	p := filepath.Join(t.TempDir(), "corrupt.bin")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newBlockStore(p); err == nil {
		t.Fatal("corrupt committed batch must refuse to boot, not serve partial data")
	}
}

func TestTornMiddleOfBatchIsNotServed(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	dir := t.TempDir()
	disk := filepath.Join(dir, "state.bin")
	_, s := openSecureDisk(t, disk, wrap)
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	oldFull, _ := os.ReadFile(disk)
	if err := s.Put(ctx, "a", []byte("two")); err != nil {
		t.Fatal(err)
	}
	newFull, _ := os.ReadFile(disk)
	ops := saveOps(t, oldFull, newFull)
	batch := ops[0].data
	// Both ends of the batch written, the middle left old: the superblock was
	// not written, so the old state stands and the torn bytes are ignored.
	img := append([]byte(nil), oldFull...)
	half := len(batch) / 2
	copy(img[ops[0].off:], batch[:half/2])
	copy(img[ops[0].off+int64(len(batch)-half/2):], batch[len(batch)-half/2:])
	p := writeImage(t, dir, "middle.bin", img)
	_, sc := openSecureDisk(t, p, wrap)
	if v, err := sc.Get(ctx, "a"); err != nil || string(v) != "one" {
		t.Fatalf("torn middle with old superblock = %q, %v", v, err)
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
	oldFull, _ := os.ReadFile(disk)
	if err := s.Put(ctx, "a", []byte("two")); err != nil {
		t.Fatal(err)
	}
	newFull, _ := os.ReadFile(disk)
	ops := saveOps(t, oldFull, newFull)
	filler := oldFiller(oldFull)
	seenOld, seenNew := false, false
	for _, mode := range []string{"zero", "oldbatches", "random"} {
		for cut := 0; cut <= totalOps(ops); cut++ {
			img := crashImage(oldFull, ops, cut, mode, filler)
			p := writeImage(t, dir, fmt.Sprintf("ow-%s-%d.bin", mode, cut), img)
			_, sc := openSecureDisk(t, p, wrap)
			v, err := sc.Get(ctx, "a")
			if err != nil {
				t.Fatalf("%s cut %d: overwritten key unreadable: %v", mode, cut, err)
			}
			switch string(v) {
			case "one":
				seenOld = true
			case "two":
				seenNew = true
			default:
				t.Fatalf("%s cut %d: value %q", mode, cut, v)
			}
		}
	}
	if !seenOld || !seenNew {
		t.Fatalf("cut loop saw old=%v new=%v", seenOld, seenNew)
	}
}

func countBatchesIn(b []byte) int {
	n := 0
	off := 0
	for off+batchHeader <= len(b) {
		if string(b[off:off+4]) != batchMagic {
			break
		}
		count := int(uint32(b[off+4])<<24 | uint32(b[off+5])<<16 | uint32(b[off+6])<<8 | uint32(b[off+7]))
		plen := int(uint32(b[off+8])<<24 | uint32(b[off+9])<<16 | uint32(b[off+10])<<8 | uint32(b[off+11]))
		_ = count
		if off+batchHeader+plen > len(b) {
			break
		}
		n++
		off += batchHeader + plen
	}
	return n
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

func TestPendingMissingOldRecordIsIntegrity(t *testing.T) {
	anchor := newFakeAnchor(t)
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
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
	base.mu.Lock()
	delete(base.m, "a")
	base.mu.Unlock()
	anchor.setFail(true)
	if err := s.Put(ctx, "a", []byte("two")); err == nil {
		t.Fatal("expected publish failure")
	}
	if _, err := s.Get(ctx, "a"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("pending with missing committed record err = %v, want integrity", err)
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
		if _, err := newSecureStore(mustBlock(t, forkA), wrap); err != nil {
			t.Fatalf("first fork should boot: %v", err)
		}
		if _, err := newSecureStore(mustBlock(t, forkB), wrap); err == nil {
			t.Fatal("second fork from the same anchored head must be refused")
		}
	})
}

func TestFormatGuard(t *testing.T) {
	dir := t.TempDir()

	t.Run("fresh zero disk formats", func(t *testing.T) {
		p := filepath.Join(dir, "zero.bin")
		preallocFile(t, p, testDiskSize)
		bs, err := newBlockStore(p)
		if err != nil {
			t.Fatalf("fresh zero disk: %v", err)
		}
		if err := bs.Put(context.Background(), "a", []byte("one")); err != nil {
			t.Fatal(err)
		}
		bs.Close()
		bs2 := mustBlock(t, p)
		defer bs2.Close()
		if v, err := bs2.Get(context.Background(), "a"); err != nil || string(v) != "one" {
			t.Fatalf("reopen = %q, %v", v, err)
		}
	})

	t.Run("old log format refused untouched", func(t *testing.T) {
		p := filepath.Join(dir, "old.bin")
		f, _ := os.Create(p)
		f.Truncate(testDiskSize)
		f.Close()
		old := make([]byte, 64)
		copy(old, "NQK1")
		f, _ = os.OpenFile(p, os.O_WRONLY, 0o600)
		f.WriteAt(old, 0)
		f.Close()
		before, _ := os.ReadFile(p)
		if _, err := newBlockStore(p); err == nil {
			t.Fatal("old format disk must be refused")
		}
		after, _ := os.ReadFile(p)
		if string(before) != string(after) {
			t.Fatal("refused disk was modified")
		}
	})

	t.Run("foreign data refused untouched", func(t *testing.T) {
		p := filepath.Join(dir, "foreign.bin")
		preallocFile(t, p, testDiskSize)
		raw := make([]byte, testDiskSize)
		raw[testDiskSize/3] = 0x7f
		os.WriteFile(p, raw, 0o600)
		before, _ := os.ReadFile(p)
		if _, err := newBlockStore(p); err == nil {
			t.Fatal("foreign disk must be refused")
		}
		after, _ := os.ReadFile(p)
		if string(before) != string(after) {
			t.Fatal("refused disk was modified")
		}
	})

	t.Run("both superblocks damaged with data refused", func(t *testing.T) {
		p := filepath.Join(dir, "damaged.bin")
		preallocFile(t, p, testDiskSize)
		bs, err := newBlockStore(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := bs.Put(context.Background(), "a", []byte("one")); err != nil {
			t.Fatal(err)
		}
		bs.Close()
		raw, _ := os.ReadFile(p)
		for i := 0; i < superSize; i++ {
			raw[slot0+int64(i)] = 0
			raw[slot1+int64(i)] = 0
		}
		os.WriteFile(p, raw, 0o600)
		before, _ := os.ReadFile(p)
		if _, err := newBlockStore(p); err == nil {
			t.Fatal("damaged superblocks with data must be refused, not reformatted")
		}
		after, _ := os.ReadFile(p)
		if string(before) != string(after) {
			t.Fatal("damaged disk was modified")
		}
	})

	t.Run("both superblock CRCs corrupted with data refused", func(t *testing.T) {
		p := filepath.Join(dir, "crc.bin")
		preallocFile(t, p, testDiskSize)
		bs, err := newBlockStore(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := bs.Put(context.Background(), "a", []byte("one")); err != nil {
			t.Fatal(err)
		}
		bs.Close()
		raw, _ := os.ReadFile(p)
		raw[slot0+5] ^= 0xff
		raw[slot1+5] ^= 0xff
		os.WriteFile(p, raw, 0o600)
		if _, err := newBlockStore(p); err == nil {
			t.Fatal("superblocks with bad CRC must be refused")
		}
	})

	t.Run("tiny disk refused", func(t *testing.T) {
		p := filepath.Join(dir, "tiny.bin")
		preallocFile(t, p, 1024)
		if _, err := newBlockStore(p); err == nil {
			t.Fatal("tiny disk must be refused")
		}
	})
}

func TestCompactionCutAtEveryByte(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	dir := t.TempDir()
	disk := filepath.Join(dir, "state.bin")
	bs, s := openSecureDiskSize(t, disk, 3<<20, wrap)
	ctxEntries := []Entry{{Key: "keep", Value: []byte("stable-value")}}
	if err := s.Put(ctx, ctxEntries[0].Key, ctxEntries[0].Value); err != nil {
		t.Fatal(err)
	}
	bigVal := []byte(fmt.Sprintf("%-512s", "x"))
	if err := s.Put(ctx, "fill", bigVal); err != nil {
		t.Fatal(err)
	}
	prev := bs.end - bs.start
	var delta int64
	for i := 0; i < 5000; i++ {
		before := bs.end - bs.start
		bigVal[0] = byte('a' + i%26)
		if err := s.Put(ctx, "fill", bigVal); err != nil {
			t.Fatal(err)
		}
		now := bs.end - bs.start
		if now < before {
			t.Fatalf("compaction happened early at iteration %d", i)
		}
		delta = now - before
		prev = now
		if prev+delta >= 2*bs.live+compactSlack {
			break
		}
	}
	if delta == 0 {
		t.Fatal("no write delta measured")
	}
	oldFull, err := os.ReadFile(disk)
	if err != nil {
		t.Fatal(err)
	}
	bigVal[0] = 'Z'
	if err := s.Put(ctx, "fill", bigVal); err != nil {
		t.Fatal(err)
	}
	newFull, _ := os.ReadFile(disk)
	ops := saveOps(t, oldFull, newFull)
	if len(ops) != 4 {
		t.Fatalf("save+compaction ops = %d, want 4", len(ops))
	}
	filler := oldFiller(oldFull)
	seenOld, seenNew := false, false
	for _, mode := range []string{"zero", "oldbatches", "random"} {
		for cut := 0; cut <= totalOps(ops); cut++ {
			if mode != "zero" && !cutTouchesSuperblock(ops, cut) && cut%53 != 0 {
				continue
			}
			img := crashImage(oldFull, ops, cut, mode, filler)
			p := writeImage(t, dir, fmt.Sprintf("comp-%s-%d.bin", mode, cut), img)
			_, sc := openSecureDisk(t, p, wrap)
			keep, err := sc.Get(ctx, "keep")
			if err != nil || string(keep) != "stable-value" {
				t.Fatalf("%s cut %d: keep = %q, %v", mode, cut, keep, err)
			}
			fill, ferr := sc.Get(ctx, "fill")
			if ferr != nil || len(fill) != 512 {
				t.Fatalf("%s cut %d: fill = %q, %v", mode, cut, fill, ferr)
			}
			if fill[0] == 'Z' {
				seenNew = true
			} else if fill[0] == 'z' || fill[0] == 'a'+byte(4999%26) || fill[0] >= 'a' && fill[0] <= 'z' {
				seenOld = true
			} else {
				t.Fatalf("%s cut %d: unknown fill state %q", mode, cut, fill[:1])
			}
		}
	}
	if !seenOld || !seenNew {
		t.Fatalf("compaction cut loop saw old=%v new=%v", seenOld, seenNew)
	}

	// A crash during compaction, then another compaction cut at every byte.
	mid := crashImage(oldFull, ops, len(ops[0].data)+len(ops[1].data)+len(ops[2].data)/2, "zero", filler)
	p := writeImage(t, dir, "after-first-crash.bin", mid)
	bs2 := mustBlock(t, p)
	s2, err := newSecureStore(bs2, wrap)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5000; i++ {
		before := bs2.end - bs2.start
		bigVal[0] = byte('A' + i%26)
		if err := s2.Put(ctx, "fill", bigVal); err != nil {
			t.Fatal(err)
		}
		now := bs2.end - bs2.start
		if now < before {
			t.Fatalf("second compaction happened early at iteration %d", i)
		}
		delta = now - before
		if now+delta >= 2*bs2.live+compactSlack {
			break
		}
	}
	midFull, _ := os.ReadFile(p)
	bigVal[0] = 'Q'
	if err := s2.Put(ctx, "fill2", bigVal); err != nil {
		t.Fatal(err)
	}
	after2, _ := os.ReadFile(p)
	ops2 := saveOps(t, midFull, after2)
	for cut := 0; cut <= totalOps(ops2); cut++ {
		if cut%7 != 0 && !cutTouchesSuperblock(ops2, cut) {
			continue
		}
		img := crashImage(midFull, ops2, cut, "zero", oldFiller(midFull))
		q := writeImage(t, dir, fmt.Sprintf("comp2-%d.bin", cut), img)
		bsq := mustBlock(t, q)
		sc, err := newSecureStore(bsq, wrap)
		if err != nil {
			t.Fatal(err)
		}
		keep, err := sc.Get(ctx, "keep")
		if err != nil || string(keep) != "stable-value" {
			t.Fatalf("second compaction cut %d: keep = %q, %v", cut, keep, err)
		}
		fill2, err := sc.Get(ctx, "fill2")
		if err != nil && !errors.Is(err, ErrNotFound) {
			t.Fatalf("second compaction cut %d: fill2 err = %v", cut, err)
		}
		if err == nil && len(fill2) != 512 {
			t.Fatalf("second compaction cut %d: fill2 len = %d", cut, len(fill2))
		}
	}
}

func TestPauseIsOneBatch(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	disk := filepath.Join(t.TempDir(), "state.bin")
	preallocFile(t, disk, testDiskSize)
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
	oldFull, _ := os.ReadFile(disk)
	if err := v.SetPausedRule(ctx, keyID, []byte(deny)); err != nil {
		t.Fatal(err)
	}
	newFull, _ := os.ReadFile(disk)
	wrap := v.store.(*secureStore).wrap
	ops := saveOps(t, oldFull, newFull)
	if len(ops) != 2 {
		t.Fatalf("pause appended %d ops, want one batch and one superblock", len(ops))
	}
	dir := t.TempDir()
	seenOld, seenNew := false, false
	for cut := 0; cut <= totalOps(ops); cut++ {
		img := crashImage(oldFull, ops, cut, "random", oldFiller(oldFull))
		p := writeImage(t, dir, fmt.Sprintf("pause-%d.bin", cut), img)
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
			t.Fatalf("cut %d: mixed pause state rule=%q marker=%q(%v)", cut, rule, marker, merr)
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
	preallocFile(t, disk, testDiskSize)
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
	oldFull, _ := os.ReadFile(disk)
	keyID, _, _, err := v.SealKeyLocked("acct1", "api.stripe.com", env, "")
	if err != nil {
		t.Fatal(err)
	}
	newFull, _ := os.ReadFile(disk)
	wrap := v.store.(*secureStore).wrap
	ops := saveOps(t, oldFull, newFull)
	if len(ops) != 2 {
		t.Fatalf("SealKeyLocked appended %d ops, want one batch and one superblock", len(ops))
	}
	keys := []string{
		boxStoreKey("acct1", "api.stripe.com"),
		keyOwnerKey(keyID),
		rulesStoreKey(keyID),
		"rulever:" + keyID,
		gatedHostsKey,
	}
	dir := t.TempDir()
	seenOld, seenNew := false, false
	for cut := 0; cut <= totalOps(ops); cut++ {
		img := crashImage(oldFull, ops, cut, "random", oldFiller(oldFull))
		p := writeImage(t, dir, fmt.Sprintf("seal-%d.bin", cut), img)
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
				t.Fatalf("cut %d: %s: %v", cut, key, err)
			}
		}
		switch present {
		case 0:
			seenOld = true
		case len(keys):
			seenNew = true
		default:
			t.Fatalf("cut %d: partial SealKeyLocked commit, %d/%d records", cut, present, len(keys))
		}
	}
	if !seenOld || !seenNew {
		t.Fatalf("cut loop saw old=%v new=%v", seenOld, seenNew)
	}
}

func TestSingleBatchOperations(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	t.Setenv("NEXQLOUD_PASSKEY_ORIGINS", testPasskeyOrigin)
	t.Setenv("NEXQLOUD_PASSKEY_RPID", testPasskeyRPID)
	dir := t.TempDir()
	disk := filepath.Join(dir, "state.bin")
	preallocFile(t, disk, testDiskSize)
	t.Setenv("NEXQLOUD_STATE_DEV", disk)
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	sec := v.store.(*secureStore)
	bs := sec.base.(*blockStore)
	appended := func(t *testing.T, fn func() error) int {
		t.Helper()
		start := bs.end
		if err := fn(); err != nil {
			t.Fatalf("op: %v", err)
		}
		end := bs.end
		if end <= start {
			return 0
		}
		f, _ := os.OpenFile(disk, os.O_RDONLY, 0)
		defer f.Close()
		buf := make([]byte, end-start)
		f.ReadAt(buf, start)
		return countBatchesIn(buf)
	}
	ctx := context.Background()
	pk1 := newTestPasskey(t, "laptop")
	pk2 := newTestPasskey(t, "phone")
	env := testEnvelope(t, v, "acct1", "api.stripe.com", "k", func(p *SealedKeyPayload) {
		p.Passkeys = []Passkey{pk1.pk, pk2.pk}
		p.RecoveryHash = recoveryHashA
		p.Rules = "rules:\n  - service: \"*\"\n    decision: deny\n"
	})
	keyID, locked, wrapped, err := v.SealKeyLocked("acct1", "api.stripe.com", env, "")
	if err != nil {
		t.Fatal(err)
	}
	if n := appended(t, func() error {
		return v.SetSignedRule(ctx, "acct1", keyID, "rules:\n  - service: \"*\"\n    decision: allow\n", 1, signedRuleAssertion(t, pk1, "acct1", keyID, "rules:\n  - service: \"*\"\n    decision: allow\n", 1))
	}); n != 2 {
		t.Fatalf("SetSignedRule appended %d batches, want 2 (assertion use + rule change)", n)
	}
	if n := appended(t, func() error {
		_, _, err := v.ResolveHold(ctx, "acct1", keyID, "api.stripe.com", "GET", "/", nil, "a1")
		return err
	}); n != 1 {
		t.Fatalf("ResolveHold appended %d batches, want 1", n)
	}
	if n := appended(t, func() error { return v.ClearPasskeys("acct1") }); n != 1 {
		t.Fatalf("ClearPasskeys appended %d batches, want 1", n)
	}
	_ = locked
	_ = wrapped
	// ImportLockedBox into a second vault sharing the dev chip on its own disk.
	disk2 := filepath.Join(dir, "state2.bin")
	preallocFile(t, disk2, testDiskSize)
	t.Setenv("NEXQLOUD_STATE_DEV", disk2)
	v2, err := New()
	if err != nil {
		t.Fatal(err)
	}
	sec2 := v2.store.(*secureStore)
	bs2 := sec2.base.(*blockStore)
	start2 := bs2.end
	pk3 := newTestPasskey(t, "next")
	env2 := testEnvelope(t, v2, "acct2", "api.github.com", "gh", func(p *SealedKeyPayload) {
		p.Passkeys = []Passkey{pk3.pk}
		p.RecoveryHash = recoveryHashA
		p.Rules = "rules:\n  - service: \"*\"\n    decision: deny\n"
	})
	keyID2, locked2, wrapped2, err := v2.SealKeyLocked("acct2", "api.github.com", env2, "")
	if err != nil {
		t.Fatal(err)
	}
	// Build a third vault disk and import the locked box there.
	disk3 := filepath.Join(dir, "state3.bin")
	preallocFile(t, disk3, testDiskSize)
	t.Setenv("NEXQLOUD_STATE_DEV", disk3)
	v3, err := New()
	if err != nil {
		t.Fatal(err)
	}
	bs3 := v3.store.(*secureStore).base.(*blockStore)
	start3 := bs3.end
	if _, _, err := v3.ImportLockedBox("acct2", "api.github.com", keyID2, locked2, wrapped2); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(disk3, os.O_RDONLY, 0)
	buf := make([]byte, bs3.end-start3)
	f.ReadAt(buf, start3)
	f.Close()
	if n := countBatchesIn(buf); n != 1 {
		t.Fatalf("ImportLockedBox appended %d batches, want 1", n)
	}
	_ = start2
}

func signedRuleAssertion(t *testing.T, p *testPasskey, accountID, ruleID, rule string, version int) Assertion {
	t.Helper()
	ch, err := ruleChallenge(accountID, ruleID, rule, version)
	if err != nil {
		t.Fatal(err)
	}
	return assertWithCount(t, p, ch, 1)
}

func TestReserveKeepsRoomForRestrictingSaves(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	dir := t.TempDir()
	disk := filepath.Join(dir, "small.bin")
	small := int64(512 << 10)
	_, s := openSecureDiskSize(t, disk, small, wrap)
	if err := s.Put(ctx, "seed", []byte("v")); err != nil {
		t.Fatal(err)
	}
	var fullErr error
	for i := 0; i < 5000; i++ {
		err := s.Put(ctx, fmt.Sprintf("allow-%04d", i), []byte("0123456789012345678901234567890123456789"))
		if err != nil {
			fullErr = err
			break
		}
	}
	if fullErr == nil {
		t.Fatal("disk never filled")
	}
	if err := s.PutRestricting(ctx, []Entry{
		{Key: "rules:k", Value: []byte("rules:\n  - service: \"*\"\n    decision: deny\n")},
		{Key: "pausemarker:k", Value: []byte("1")},
	}); err != nil {
		t.Fatalf("pause did not fit in reserve: %v", err)
	}
	if v, err := s.Get(ctx, "pausemarker:k"); err != nil || string(v) != "1" {
		t.Fatalf("pause marker = %q, %v", v, err)
	}
	if err := s.PutRestricting(ctx, []Entry{{Key: "blocked:acct\x00a1", Value: []byte("1")}}); err != nil {
		t.Fatalf("block did not fit in reserve: %v", err)
	}
	if err := s.Put(ctx, "allow-after", []byte("should fail")); err == nil {
		t.Fatal("allowed save should still be refused while full")
	}
}

func TestRestrictingWritesApplyImmediatelyAndOrder(t *testing.T) {
	anchor := newFakeAnchor(t)
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	disk := filepath.Join(t.TempDir(), "state.bin")
	bs, s := openSecureDisk(t, disk, wrap)
	if err := s.Put(ctx, "blocked", []byte("0")); err != nil {
		t.Fatal(err)
	}
	anchor.setFail(true)
	err := s.PutRestricting(ctx, []Entry{{Key: "blocked", Value: []byte("1")}})
	if !errors.Is(err, ErrNotSaved) {
		t.Fatalf("restricting save during outage err = %v, want ErrNotSaved", err)
	}
	if v, err := s.Get(ctx, "blocked"); err != nil || string(v) != "1" {
		t.Fatalf("block not active in memory: %q, %v", v, err)
	}
	anchor.setFail(false)
	// A newer signed unblock commits and supersedes the older pending block.
	if err := s.PutBatch(ctx, []Entry{{Key: "blocked", Value: []byte("0")}}); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Get(ctx, "blocked"); string(v) != "0" {
		t.Fatalf("blocked after unblock = %q, want 0", v)
	}
	bs.Close()
	bs2 := mustBlock(t, disk)
	s2, err := newSecureStore(bs2, wrap)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := s2.Get(ctx, "blocked"); string(v) != "0" {
		t.Fatalf("restart after unblock = %q, want 0", v)
	}

	// Newer block after an older unblock that failed at publish.
	if err := s2.PutBatch(ctx, []Entry{{Key: "blocked", Value: []byte("1")}}); err != nil {
		t.Fatal(err)
	}
	anchor.setFail(true)
	if err := s2.PutBatch(ctx, []Entry{{Key: "blocked", Value: []byte("0")}}); err == nil {
		t.Fatal("unblock during outage must fail")
	}
	if v, _ := s2.Get(ctx, "blocked"); string(v) != "1" {
		t.Fatalf("unblock became visible before publish: %q", v)
	}
	if err := s2.PutRestricting(ctx, []Entry{{Key: "blocked", Value: []byte("1")}}); !errors.Is(err, ErrNotSaved) {
		t.Fatalf("block during outage err = %v, want ErrNotSaved", err)
	}
	anchor.setFail(false)
	if err := s2.PutRestricting(ctx, []Entry{{Key: "blocked", Value: []byte("1")}}); err != nil {
		t.Fatalf("block after recovery: %v", err)
	}
	if v, _ := s2.Get(ctx, "blocked"); string(v) != "1" {
		t.Fatalf("newer block = %q, want 1", v)
	}
	bs2.Close()
	s3, err := newSecureStore(mustBlock(t, disk), wrap)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := s3.Get(ctx, "blocked"); string(v) != "1" {
		t.Fatalf("restart after newer block = %q, want 1", v)
	}
}

func TestRestartBeforeAndAfterPauseSave(t *testing.T) {
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	entries := []Entry{
		{Key: "rules:k", Value: []byte("rules:\n  - service: \"*\"\n    decision: deny\n")},
		{Key: "pausemarker:k", Value: []byte("1")},
	}

	t.Run("before save", func(t *testing.T) {
		t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
		disk := filepath.Join(t.TempDir(), "state.bin")
		_, s := openSecureDisk(t, disk, wrap)
		if err := s.Put(ctx, "rules:k", []byte("rules:\n  - service: \"*\"\n    decision: allow\n")); err != nil {
			t.Fatal(err)
		}
		flaky := &failingPutStore{Store: s.base, fail: true}
		sf, err := newSecureStore(flaky, wrap)
		if err != nil {
			t.Fatal(err)
		}
		if err := sf.PutRestricting(ctx, entries); !errors.Is(err, ErrNotSaved) {
			t.Fatalf("pause with disk down err = %v, want ErrNotSaved", err)
		}
		if v, err := sf.Get(ctx, "pausemarker:k"); err != nil || string(v) != "1" {
			t.Fatalf("pause not active: %q, %v", v, err)
		}
		flaky.fail = false
		_, s2 := openSecureDisk(t, disk, wrap)
		if _, err := s2.Get(ctx, "pausemarker:k"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("pause survived a restart before it was saved: err=%v", err)
		}
	})

	t.Run("after save", func(t *testing.T) {
		anchor := newFakeAnchor(t)
		t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
		disk := filepath.Join(t.TempDir(), "state.bin")
		bs, s := openSecureDisk(t, disk, wrap)
		if err := s.Put(ctx, "rules:k", []byte("rules:\n  - service: \"*\"\n    decision: allow\n")); err != nil {
			t.Fatal(err)
		}
		anchor.setFail(true)
		if err := s.PutRestricting(ctx, entries); !errors.Is(err, ErrNotSaved) {
			t.Fatalf("pause during outage err = %v, want ErrNotSaved", err)
		}
		if v, err := s.Get(ctx, "pausemarker:k"); err != nil || string(v) != "1" {
			t.Fatalf("pause not active: %q, %v", v, err)
		}
		bs.Close()
		anchor.setFail(false)
		_, s2 := openSecureDisk(t, disk, wrap)
		if v, err := s2.Get(ctx, "pausemarker:k"); err != nil || string(v) != "1" {
			t.Fatalf("saved pause lost after restart: %q, %v", v, err)
		}
	})
}

func TestAnchorHangDoesNotBlockReads(t *testing.T) {
	anchor := newFakeAnchor(t)
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", anchor.srv.URL)
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	disk := filepath.Join(t.TempDir(), "state.bin")
	_, s := openSecureDisk(t, disk, wrap)
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	block, entered := anchor.setHang()
	done := make(chan error, 1)
	go func() {
		done <- s.Put(ctx, "b", []byte("bee"))
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("anchor never received the publish")
	}
	start := time.Now()
	for i := 0; i < 50; i++ {
		if v, err := s.Get(ctx, "a"); err != nil || string(v) != "one" {
			t.Fatalf("read during hang = %q, %v", v, err)
		}
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("reads took %v while the anchor hung", d)
	}
	close(block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestWeekOfResendStaysBounded(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	disk := filepath.Join(t.TempDir(), "big.bin")
	const big = 64 << 20
	bs, s := openSecureDiskSize(t, disk, big, wrap)
	keys := []string{"s1", "s2", "s3", "s4", "s5"}
	vals := map[string][]byte{}
	for _, k := range keys {
		vals[k] = []byte("value-of-" + k + "-" + string(make([]byte, 0)))
		if err := s.Put(ctx, k, vals[k]); err != nil {
			t.Fatal(err)
		}
	}
	usedAfterInitial := bs.end - bs.start
	const cycles = 30240
	for c := 0; c < cycles; c++ {
		for _, k := range keys {
			if err := s.Put(ctx, k, vals[k]); err != nil {
				t.Fatalf("cycle %d: %v", c, err)
			}
		}
	}
	if used := bs.end - bs.start; used != usedAfterInitial {
		t.Fatalf("unchanged week grew disk %d -> %d", usedAfterInitial, used)
	}
	compactions := 0
	prevActive := bs.active
	for c := 0; c < cycles; c++ {
		for _, k := range keys {
			if err := s.Put(ctx, k, vals[k]); err != nil {
				t.Fatalf("cycle %d: %v", c, err)
			}
		}
		if c%10 == 0 {
			vals["s1"] = []byte(fmt.Sprintf("value-s1-byte-%06d-%s", c, "abcdefghijklmnopqrstuvwxyz0123456789"))
			if err := s.Put(ctx, "s1", vals["s1"]); err != nil {
				t.Fatalf("cycle %d change: %v", c, err)
			}
		}
		if bs.active != prevActive {
			compactions++
			prevActive = bs.active
		}
	}
	used := bs.end - bs.start
	if compactions == 0 {
		t.Fatal("week with regular changes never compacted")
	}
	if used > 2<<20 {
		t.Fatalf("week with regular changes grew disk to %d bytes", used)
	}
	if v, err := s.Get(ctx, "s1"); err != nil || string(v) != string(vals["s1"]) {
		t.Fatalf("s1 = %q, %v", v, err)
	}
	bs.Close()
	bs2 := mustBlock(t, disk)
	s2, err := newSecureStore(bs2, wrap)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if v, err := s2.Get(ctx, k); err != nil || string(v) != string(vals[k]) {
			t.Fatalf("reopened %s = %q, %v", k, v, err)
		}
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
