package vault

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"os"
	"sort"
	"sync"
)

// blockStore keeps the vault's wrapped state on a raw virtio-blk disk (no
// filesystem in the measured guest). The disk has two fixed halves and two
// alternating superblocks at fixed offsets; the newest valid superblock names
// the active half and the valid log end. Batches are written whole and only
// applied on replay when complete and CRC-valid. Compaction writes the live
// records into the inactive half, then switches the superblock. Every value is
// already sealed under the chip key by the vault, so the host can read or wipe
// the disk but cannot open or forge an entry.

const (
	superMagic    = "NQSB"
	superSize     = 36
	slot0         = 0
	slot1         = 4096
	headersBytes  = 8192
	minHalfBytes  = 64 << 10
	compactSlack  = 1 << 20
	batchMagic    = "NQK2"
	batchHeader   = 16
	entryHeader   = 8
	maxBatchBytes = 32 << 20
)

type superblock struct {
	gen   uint64
	half  int
	start int64
	end   int64
}

func (sb superblock) encode() []byte {
	b := make([]byte, superSize)
	copy(b[:4], superMagic)
	binary.BigEndian.PutUint64(b[4:12], sb.gen)
	binary.BigEndian.PutUint32(b[12:16], uint32(sb.half))
	binary.BigEndian.PutUint64(b[16:24], uint64(sb.start))
	binary.BigEndian.PutUint64(b[24:32], uint64(sb.end))
	binary.BigEndian.PutUint32(b[32:36], crc32.ChecksumIEEE(b[:32]))
	return b
}

func decodeSuperblock(b []byte) (superblock, bool) {
	var sb superblock
	if len(b) < superSize || string(b[:4]) != superMagic {
		return sb, false
	}
	if binary.BigEndian.Uint32(b[32:36]) != crc32.ChecksumIEEE(b[:32]) {
		return sb, false
	}
	sb.gen = binary.BigEndian.Uint64(b[4:12])
	sb.half = int(binary.BigEndian.Uint32(b[12:16]))
	sb.start = int64(binary.BigEndian.Uint64(b[16:24]))
	sb.end = int64(binary.BigEndian.Uint64(b[24:32]))
	return sb, true
}

type blockStore struct {
	mu       sync.Mutex
	f        *os.File
	size     int64
	halfOff  [2]int64
	halfSize int64
	gen      uint64
	active   int
	start    int64
	end      int64
	reserve  int64
	live     int64
	logged80 bool
	failed   error
	m        map[string][]byte
}

func newBlockStore(path string) (*blockStore, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	s := &blockStore{f: f, m: map[string][]byte{}}
	if err := s.open(); err != nil {
		f.Close()
		return nil, err
	}
	return s, nil
}

func (s *blockStore) open() error {
	size, err := s.f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if size < headersBytes+2*minHalfBytes {
		return fmt.Errorf("vault: state disk too small (%d bytes)", size)
	}
	s.size = size
	s.halfSize = (size - headersBytes) / 2
	s.halfOff = [2]int64{headersBytes, headersBytes + s.halfSize}

	var best superblock
	found := false
	for _, off := range []int64{slot0, slot1} {
		buf := make([]byte, superSize)
		if _, err := s.f.ReadAt(buf, off); err != nil {
			return err
		}
		sb, ok := decodeSuperblock(buf)
		if !ok || !s.validLayout(sb) {
			continue
		}
		if !found || sb.gen > best.gen {
			best, found = sb, true
		}
	}
	if !found {
		zero, err := s.allZero()
		if err != nil {
			return err
		}
		if !zero {
			head := make([]byte, 4)
			_, _ = s.f.ReadAt(head, 0)
			if string(head) == "NQK1" || string(head) == batchMagic {
				return errors.New("vault: state disk is in an old log format; provision a fresh disk")
			}
			return errors.New("vault: state disk is not formatted or is damaged; refusing to use it")
		}
		sb := superblock{gen: 1, half: 0, start: s.halfOff[0], end: s.halfOff[0]}
		if err := s.writeSuperblock(sb); err != nil {
			return err
		}
		best = sb
	}
	if err := s.replay(best); err != nil {
		return err
	}
	if err := s.maybeCompact(); err != nil {
		s.fail(err)
	}
	return nil
}

func (s *blockStore) validLayout(sb superblock) bool {
	if sb.gen == 0 || sb.half < 0 || sb.half > 1 {
		return false
	}
	start := s.halfOff[sb.half]
	return sb.start == start && sb.end >= start && sb.end <= start+s.halfSize
}

func (s *blockStore) allZero() (bool, error) {
	buf := make([]byte, 1<<20)
	for off := int64(0); off < s.size; {
		n := int64(len(buf))
		if s.size-off < n {
			n = s.size - off
		}
		if _, err := s.f.ReadAt(buf[:n], off); err != nil {
			return false, err
		}
		for _, b := range buf[:n] {
			if b != 0 {
				return false, nil
			}
		}
		off += n
	}
	return true, nil
}

func (s *blockStore) writeSuperblock(sb superblock) error {
	off := int64(slot0)
	if sb.gen%2 == 1 {
		off = slot1
	}
	if _, err := s.f.WriteAt(sb.encode(), off); err != nil {
		return fmt.Errorf("vault: state disk superblock write: %w", err)
	}
	if err := s.f.Sync(); err != nil {
		return fmt.Errorf("vault: state disk superblock sync: %w", err)
	}
	return nil
}

func (s *blockStore) replay(sb superblock) error {
	off := sb.start
	for off < sb.end {
		if off+batchHeader > sb.end {
			return fmt.Errorf("vault: state disk log corrupt at %d", off)
		}
		hdr := make([]byte, batchHeader)
		if _, err := s.f.ReadAt(hdr, off); err != nil {
			return err
		}
		if string(hdr[:4]) != batchMagic {
			return fmt.Errorf("vault: state disk log corrupt at %d", off)
		}
		count := int(binary.BigEndian.Uint32(hdr[4:8]))
		plen := int64(binary.BigEndian.Uint32(hdr[8:12]))
		sum := binary.BigEndian.Uint32(hdr[12:16])
		if count <= 0 || count > 1<<20 || plen < 0 || plen > maxBatchBytes || off+batchHeader+plen > sb.end {
			return fmt.Errorf("vault: state disk log corrupt at %d", off)
		}
		payload := make([]byte, plen)
		if _, err := s.f.ReadAt(payload, off+batchHeader); err != nil {
			return err
		}
		if crc32.ChecksumIEEE(payload) != sum {
			return fmt.Errorf("vault: state disk log corrupt at %d", off)
		}
		entries, deleted, ok := parseBatch(payload, count)
		if !ok {
			return fmt.Errorf("vault: state disk log corrupt at %d", off)
		}
		for k := range deleted {
			delete(s.m, k)
		}
		for k, v := range entries {
			s.m[k] = v
		}
		off += batchHeader + plen
	}
	s.gen = sb.gen
	s.active = sb.half
	s.start = sb.start
	s.end = off
	s.live = s.liveBytes()
	return nil
}

func parseBatch(payload []byte, count int) (map[string][]byte, map[string]bool, bool) {
	out := make(map[string][]byte, count)
	deleted := map[string]bool{}
	off := 0
	for i := 0; i < count; i++ {
		if off+entryHeader > len(payload) {
			return nil, nil, false
		}
		klen := int(binary.BigEndian.Uint32(payload[off : off+4]))
		rawLen := binary.BigEndian.Uint32(payload[off+4 : off+8])
		del := rawLen&(1<<31) != 0
		vlen := int(rawLen &^ (1 << 31))
		off += entryHeader
		if klen <= 0 || klen > 1<<20 || vlen < 0 || vlen > 8<<20 || off+klen+vlen > len(payload) {
			return nil, nil, false
		}
		key := string(payload[off : off+klen])
		if del {
			deleted[key] = true
		} else {
			out[key] = append([]byte(nil), payload[off+klen:off+klen+vlen]...)
		}
		off += klen + vlen
	}
	if off != len(payload) {
		return nil, nil, false
	}
	return out, deleted, true
}

func encodeBatch(entries []Entry) ([]byte, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	plen := 0
	for _, e := range entries {
		if len(e.Key) == 0 || len(e.Key) > 1<<20 || len(e.Value) > 8<<20 {
			return nil, errors.New("vault: block store record too large")
		}
		plen += entryHeader + len(e.Key)
		if !e.Delete {
			plen += len(e.Value)
		}
	}
	if plen > maxBatchBytes {
		return nil, errors.New("vault: block store batch too large")
	}
	payload := make([]byte, 0, plen)
	var hdr [entryHeader]byte
	for _, e := range entries {
		vlen := uint32(len(e.Value))
		if e.Delete {
			vlen = 1 << 31
		}
		binary.BigEndian.PutUint32(hdr[0:4], uint32(len(e.Key)))
		binary.BigEndian.PutUint32(hdr[4:8], vlen)
		payload = append(payload, hdr[:]...)
		payload = append(payload, e.Key...)
		if !e.Delete {
			payload = append(payload, e.Value...)
		}
	}
	head := make([]byte, batchHeader)
	copy(head[:4], batchMagic)
	binary.BigEndian.PutUint32(head[4:8], uint32(len(entries)))
	binary.BigEndian.PutUint32(head[8:12], uint32(len(payload)))
	binary.BigEndian.PutUint32(head[12:16], crc32.ChecksumIEEE(payload))
	return append(head, payload...), nil
}

func (s *blockStore) liveBytes() int64 {
	var n int64
	for k, v := range s.m {
		n += entryHeader + int64(len(k)+len(v))
	}
	return n
}

func (s *blockStore) Get(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[key]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

func (s *blockStore) Put(ctx context.Context, key string, value []byte) error {
	return s.PutBatch(ctx, []Entry{{Key: key, Value: value}})
}

func (s *blockStore) PutRestricting(ctx context.Context, entries []Entry) error {
	tagged := make([]Entry, len(entries))
	for i, e := range entries {
		e.Restricting = true
		tagged[i] = e
	}
	return s.PutBatch(ctx, tagged)
}

func (s *blockStore) PutBatch(_ context.Context, entries []Entry) error {
	if len(entries) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed != nil {
		return fmt.Errorf("vault: state disk failed, restart required: %w", s.failed)
	}
	rec, err := encodeBatch(entries)
	if err != nil {
		return err
	}
	restricting := true
	for _, e := range entries {
		if !e.Restricting {
			restricting = false
			break
		}
	}
	limit := s.halfOff[s.active] + s.halfSize
	if !restricting {
		limit -= s.reserve
	}
	if s.end+int64(len(rec)) > limit {
		log.Printf("sealed-vault: state disk write refused: %d of %d bytes used", s.end-s.start, s.halfSize)
		return errors.New("vault: state disk full")
	}
	if _, err := s.f.WriteAt(rec, s.end); err != nil {
		return s.fail(fmt.Errorf("vault: state disk write: %w", err))
	}
	if err := s.f.Sync(); err != nil {
		return s.fail(fmt.Errorf("vault: state disk sync: %w", err))
	}
	newEnd := s.end + int64(len(rec))
	sb := superblock{gen: s.gen + 1, half: s.active, start: s.start, end: newEnd}
	if err := s.writeSuperblock(sb); err != nil {
		return s.fail(err)
	}
	s.gen = sb.gen
	s.end = newEnd
	for _, e := range entries {
		if old, ok := s.m[e.Key]; ok {
			s.live -= entryHeader + int64(len(e.Key)+len(old))
		}
		if e.Delete {
			delete(s.m, e.Key)
			continue
		}
		s.m[e.Key] = append([]byte(nil), e.Value...)
		s.live += entryHeader + int64(len(e.Key)+len(e.Value))
	}
	s.logFullness()
	if err := s.maybeCompact(); err != nil {
		s.fail(err)
	}
	return nil
}

func (s *blockStore) fail(err error) error {
	if s.failed == nil {
		s.failed = err
	}
	return fmt.Errorf("vault: state disk failed, restart required: %w", err)
}

func (s *blockStore) setReserve(n int64) {
	s.mu.Lock()
	s.reserve = n
	s.mu.Unlock()
}

func (s *blockStore) stats() (used, capacity int64, full, failed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statsLocked()
}

func (s *blockStore) statsLocked() (used, capacity int64, full, failed bool) {
	used = s.end - s.start
	capacity = s.halfSize
	full = used+s.reserve >= capacity
	failed = s.failed != nil
	return used, capacity, full, failed
}

func (s *blockStore) logFullness() {
	used := s.end - s.start
	pct := used * 100 / s.halfSize
	if pct >= 80 && !s.logged80 {
		log.Printf("sealed-vault: state disk %d%% used (%d of %d bytes)", pct, used, s.halfSize)
		s.logged80 = true
	}
	if pct < 70 {
		s.logged80 = false
	}
}

func (s *blockStore) maybeCompact() error {
	if s.end-s.start <= 2*s.live+compactSlack {
		return nil
	}
	if err := s.compact(); err != nil {
		log.Printf("sealed-vault: state disk compaction failed: %v", err)
		return err
	}
	return nil
}

func (s *blockStore) compact() error {
	other := 1 - s.active
	off := s.halfOff[other]
	limit := off + s.halfSize
	keys := make([]string, 0, len(s.m))
	for k := range s.m {
		if k != manifestStoreKey {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var batch []Entry
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		rec, err := encodeBatch(batch)
		if err != nil {
			return err
		}
		if off+int64(len(rec)) > limit {
			return errors.New("compacted state does not fit in one half")
		}
		if _, err := s.f.WriteAt(rec, off); err != nil {
			return fmt.Errorf("vault: state disk compact write: %w", err)
		}
		off += int64(len(rec))
		batch = batch[:0]
		return nil
	}
	for _, k := range keys {
		batch = append(batch, Entry{Key: k, Value: s.m[k]})
		if len(batch) >= 64 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if mb, ok := s.m[manifestStoreKey]; ok {
		batch = append(batch, Entry{Key: manifestStoreKey, Value: mb})
	}
	if err := flush(); err != nil {
		return err
	}
	if err := s.f.Sync(); err != nil {
		return fmt.Errorf("vault: state disk compact sync: %w", err)
	}
	sb := superblock{gen: s.gen + 1, half: other, start: s.halfOff[other], end: off}
	if err := s.writeSuperblock(sb); err != nil {
		return err
	}
	s.gen = sb.gen
	s.active = other
	s.start = sb.start
	s.end = off
	s.logged80 = false
	return nil
}

func (s *blockStore) Close() error { return s.f.Close() }
