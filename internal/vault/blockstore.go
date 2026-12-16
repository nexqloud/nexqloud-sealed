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
// filesystem in the measured guest). Records are an append-only log; every
// value is already sealed under the chip key by the vault, so the host can
// read or wipe the disk but cannot open or forge an entry (bad CRC/auth fails
// closed). The host could roll back to an older disk, which receipts and rule
// versions make visible.

const blockMagic = "NQK1"
const blockHeader = 16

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
	hdr := make([]byte, blockHeader)
	for off+blockHeader <= size {
		if _, err := s.f.ReadAt(hdr, off); err != nil {
			return err
		}
		if string(hdr[:4]) != blockMagic {
			break // end of log (zeroed disk or torn tail)
		}
		keyLen := int64(binary.BigEndian.Uint32(hdr[4:8]))
		valLen := int64(binary.BigEndian.Uint32(hdr[8:12]))
		sum := binary.BigEndian.Uint32(hdr[12:16])
		if keyLen <= 0 || keyLen > 1<<20 || valLen < 0 || valLen > 8<<20 || off+blockHeader+keyLen+valLen > size {
			break
		}
		buf := make([]byte, keyLen+valLen)
		if _, err := s.f.ReadAt(buf, off+blockHeader); err != nil {
			return err
		}
		if crc32.ChecksumIEEE(buf) != sum {
			break // corrupt tail; ignore records from here on
		}
		key := string(buf[:keyLen])
		val := append([]byte(nil), buf[keyLen:]...)
		s.m[key] = val
		off += blockHeader + keyLen + valLen
	}
	s.end = off
	return nil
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

func (s *blockStore) Put(_ context.Context, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(key) == 0 || len(key) > 1<<20 || len(value) > 8<<20 {
		return errors.New("vault: block store record too large")
	}
	body := make([]byte, len(key)+len(value))
	copy(body, key)
	copy(body[len(key):], value)
	hdr := make([]byte, blockHeader)
	copy(hdr[:4], blockMagic)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(key)))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(value)))
	binary.BigEndian.PutUint32(hdr[12:16], crc32.ChecksumIEEE(body))
	rec := append(hdr, body...)
	if _, err := s.f.WriteAt(rec, s.end); err != nil {
		return fmt.Errorf("vault: state disk write: %w", err)
	}
	if err := s.f.Sync(); err != nil {
		return fmt.Errorf("vault: state disk sync: %w", err)
	}
	s.end += int64(len(rec))
	s.m[key] = append([]byte(nil), value...)
	return nil
}

func (s *blockStore) Close() error { return s.f.Close() }
