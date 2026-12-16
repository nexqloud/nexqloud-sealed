//go:build !sealedprod

package devmode

import (
	"os"
	"strings"
)

func Enabled() bool {
	v := strings.TrimSpace(os.Getenv("NEXQLOUD_DEV"))
	return v == "1" || strings.EqualFold(v, "true")
}

// CompiledOut reports whether this build refuses dev mode entirely.
func CompiledOut() bool { return false }
