package vault

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestStorePersistsCiphertextOutside proves the sealed box and rule set are
// written to the outside store (disk) and never contain the plaintext key.
func TestStorePersistsCiphertextOutside(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NEXQLOUD_DEV", "1")
	t.Setenv("NEXQLOUD_VAULT_STORE_DIR", dir)

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}

	pub, err := ParseSealPublicKey(v.SealPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	const secret = "sk_live_plaintext_must_never_persist"
	env := wrapTestKey(t, pub, "acct1", []string{"stripe"}, secret)
	if _, err := v.SealKey("acct1", "stripe", env); err != nil {
		t.Fatal(err)
	}
	if err := v.SetRule(context.Background(), "acct1", []byte("rules:\n  - decision: allow\n")); err != nil {
		t.Fatal(err)
	}

	files := map[string]bool{}
	err = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := os.ReadFile(path)
		files[path] = true
		if strings.Contains(string(b), secret) {
			t.Fatalf("plaintext key leaked to store file %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The locked key box and its key-id index, the wrapped seed and its indexes,
	// the key-owner index, a rule set and the gated-host index: eight blobs.
	if len(files) != 8 {
		t.Fatalf("expected 8 store files, found %d", len(files))
	}
}
