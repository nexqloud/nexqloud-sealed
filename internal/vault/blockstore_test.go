package vault

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestBlockStorePersistsAcrossReopenAndRejectsTamper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.disk")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()

	s, err := newBlockStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(context.Background(), "seed:acct1", []byte("wrapped-seed-a")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(context.Background(), "box:acct1", []byte("locked-box-b")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(context.Background(), "seed:acct1", []byte("wrapped-seed-a2")); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s2, err := newBlockStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s2.Get(context.Background(), "seed:acct1")
	if err != nil || string(got) != "wrapped-seed-a2" {
		t.Fatalf("reopen seed = %q, %v", got, err)
	}
	got, err = s2.Get(context.Background(), "box:acct1")
	if err != nil || string(got) != "locked-box-b" {
		t.Fatalf("reopen box = %q, %v", got, err)
	}
	s2.Close()

	// Flip a byte in the persisted record: the store must not surface it.
	raw, _ := os.ReadFile(path)
	for i := batchHeader; i < batchHeader+20; i++ {
		if raw[i] != 0 {
			raw[i] ^= 0xff
			break
		}
	}
	os.WriteFile(path, raw, 0o600)
	s3, err := newBlockStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s3.Close()
	if _, err := s3.Get(context.Background(), "seed:acct1"); err == nil {
		t.Fatal("tampered record must not be served")
	}
}
