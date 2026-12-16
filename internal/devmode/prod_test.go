//go:build sealedprod

package devmode

import "testing"

func TestDevModeCompiledOut(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	if Enabled() {
		t.Fatal("production build must ignore NEXQLOUD_DEV")
	}
	if !CompiledOut() {
		t.Fatal("CompiledOut must be true in the sealedprod build")
	}
}
