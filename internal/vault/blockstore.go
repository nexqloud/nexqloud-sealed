package vault

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sync"
)

// blockStore keeps the vault's wrapped state on a raw virtio-blk disk (no
// filesystem in the measured guest). State is an append-only log of batches;
// every value is already sealed under the chip key by the vault, so the host
// can read or wipe the disk but cannot open or forge an entry (bad CRC/auth
// fails closed). A batch is written whole and applied on replay only when its
// length and CRC are intact, so a crash never leaves half a save behind. The
// host could roll back to an older disk, which receipts and rule versions make
// visible.

const batchMagic = "NQK2"
const batchHeader = 16
const entryHeader = 8
const maxBatchBytes = 32 << 20

type blockStore struct {
	mu  sync.Mutex
	f   *os.File
	end int64
	m   map[string][]byte
}

func newBlockStore(path string) (*blockStore, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	s := &blockStore{f: f, m: map[string][]byte{}}
	if err := s.replay(); err != nil {
		f.Close()
		return nil, err
	}
	return s, nil
}

func (s *blockStore) replay() error {
	// Block devices report size 0 from Stat; seek to the end works for both
	// raw devices and regular files.
	size, err := s.f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	var off int64
	hdr := make([]byte, batchHeader)
	for off+batchHeader <= size {
		if _, err := s.f.ReadAt(hdr, off); err != nil {
			return err
		}
		if string(hdr[:4]) != batchMagic {
			break // end of log (zeroed disk or torn tail)
		}
		count := int(binary.BigEndian.Uint32(hdr[4:8]))
		plen := int64(binary.BigEndian.Uint32(hdr[8:12]))
		sum := binary.BigEndian.Uint32(hdr[12:16])
		if count <= 0 || count > 1<<20 || plen < 0 || plen > maxBatchBytes || off+batchHeader+plen > size {
			break
		}
		payload := make([]byte, plen)
		if _, err := s.f.ReadAt(payload, off+batchHeader); err != nil {
			return err
		}
		if crc32.ChecksumIEEE(payload) != sum {
			break // corrupt or unfinished batch: ignore it and anything after
		}
		entries, ok := parseBatch(payload, count)
		if !ok {
			break
		}
		for k, v := range entries {
			s.m[k] = v
		}
		off += batchHeader + plen
	}
	s.end = off
	return nil
}

func parseBatch(payload []byte, count int) (map[string][]byte, bool) {
	out := make(map[string][]byte, count)
	off := 0
	for i := 0; i < count; i++ {
		if off+entryHeader > len(payload) {
			return nil, false
		}
		klen := int(binary.BigEndian.Uint32(payload[off : off+4]))
		vlen := int(binary.BigEndian.Uint32(payload[off+4 : off+8]))
		off += entryHeader
		if klen <= 0 || klen > 1<<20 || vlen < 0 || vlen > 8<<20 || off+klen+vlen > len(payload) {
			return nil, false
		}
		out[string(payload[off:off+klen])] = append([]byte(nil), payload[off+klen:off+klen+vlen]...)
		off += klen + vlen
	}
	if off != len(payload) {
		return nil, false
	}
	return out, true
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

func (s *blockStore) PutBatch(_ context.Context, entries []Entry) error {
	if len(entries) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	plen := 0
	for _, e := range entries {
		if len(e.Key) == 0 || len(e.Key) > 1<<20 || len(e.Value) > 8<<20 {
			return errors.New("vault: block store record too large")
		}
		plen += entryHeader + len(e.Key) + len(e.Value)
	}
	if plen > maxBatchBytes {
		return errors.New("vault: block store batch too large")
	}
	payload := make([]byte, 0, plen)
	var hdr [entryHeader]byte
	for _, e := range entries {
		binary.BigEndian.PutUint32(hdr[0:4], uint32(len(e.Key)))
		binary.BigEndian.PutUint32(hdr[4:8], uint32(len(e.Value)))
		payload = append(payload, hdr[:]...)
		payload = append(payload, e.Key...)
		payload = append(payload, e.Value...)
	}
	head := make([]byte, batchHeader)
	copy(head[:4], batchMagic)
	binary.BigEndian.PutUint32(head[4:8], uint32(len(entries)))
	binary.BigEndian.PutUint32(head[8:12], uint32(len(payload)))
	binary.BigEndian.PutUint32(head[12:16], crc32.ChecksumIEEE(payload))
	rec := append(head, payload...)
	if _, err := s.f.WriteAt(rec, s.end); err != nil {
		return fmt.Errorf("vault: state disk write: %w", err)
	}
	if err := s.f.Sync(); err != nil {
		return fmt.Errorf("vault: state disk sync: %w", err)
	}
	s.end += int64(len(rec))
	for _, e := range entries {
		s.m[e.Key] = append([]byte(nil), e.Value...)
	}
	return nil
}

func (s *blockStore) Close() error { return s.f.Close() }
