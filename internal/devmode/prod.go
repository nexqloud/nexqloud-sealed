//go:build sealedprod

package devmode

// Enabled is always false in the production-tagged build: no runtime setting
// can switch the vault onto the deterministic dev chip/seed.
func Enabled() bool { return false }

// CompiledOut reports whether this build refuses dev mode entirely.
func CompiledOut() bool { return true }
