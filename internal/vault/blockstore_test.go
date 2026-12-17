package vault

import (
	"bytes"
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
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	s.Close()

	raw, _ := os.ReadFile(path)
	idx := bytes.Index(raw, []byte("wrapped-seed-a"))
	if idx < 0 {
		t.Fatal("written value not found on disk")
	}
	raw[idx] ^= 0xff
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if s3, err := newBlockStore(path); err == nil {
		if _, err := s3.Get(context.Background(), "seed:acct1"); err == nil {
			t.Fatal("tampered record must not be served")
		}
	}
	if err := os.WriteFile(path, before, 0o600); err != nil {
		t.Fatal(err)
	}
	after2, _ := os.ReadFile(path)
	if !bytes.Equal(after, after2) {
		t.Fatal("sanity")
	}
	s4, err := newBlockStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s4.Close()
	got, err := s4.Get(context.Background(), "seed:acct1")
	if err != nil || string(got) != "wrapped-seed-a" {
		t.Fatalf("reopen seed = %q, %v", got, err)
	}
	got, err = s4.Get(context.Background(), "box:acct1")
	if err != nil || string(got) != "locked-box-b" {
		t.Fatalf("reopen box = %q, %v", got, err)
	}
}
