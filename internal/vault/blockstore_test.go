package vault

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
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

func TestDiskErrorRefusesLaterSaves(t *testing.T) {
	t.Setenv("NEXQLOUD_STATE_ANCHOR_URL", "")
	ctx := context.Background()
	wrap := []byte(testWrapKey)
	disk := filepath.Join(t.TempDir(), "state.bin")
	bs, s := openSecureDisk(t, disk, wrap)
	if err := s.Put(ctx, "a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	bs.f.Close()
	if err := s.Put(ctx, "a", []byte("two")); err == nil {
		t.Fatal("write on a failed disk must error")
	}
	err := s.Put(ctx, "b", []byte("bee"))
	if err == nil || !strings.Contains(err.Error(), "restart required") {
		t.Fatalf("later save err = %v, want restart required", err)
	}
	if v, err := s.Get(ctx, "a"); err != nil || string(v) != "one" {
		t.Fatalf("read after disk error = %q, %v", v, err)
	}
	if _, _, _, failed, ok := s.diskUsage(); !ok || !failed {
		t.Fatalf("diskUsage failed = %v ok = %v", failed, ok)
	}
	bs2 := mustBlock(t, disk)
	defer bs2.Close()
	s2, err := newSecureStore(bs2, wrap)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s2.Get(ctx, "a"); err != nil || string(v) != "one" {
		t.Fatalf("disk state after error = %q, %v", v, err)
	}
}
