package main

import (
	"fmt"
	"sort"
	"strings"
)

// allowedHostSettings is the closed list of NEXQLOUD_* values the host may
// pass in the guest env. Everything security-bearing (measurement, rules)
// lives in the measured image; unknown settings stop the boot.
var allowedHostSettings = map[string]bool{
	"NEXQLOUD_VAULT_ADDR":          true,
	"NEXQLOUD_VAULT_CONTROL_ADDR":  true,
	"NEXQLOUD_VAULT_STORE_DIR":     true,
	"NEXQLOUD_VAULT_TLS_CERT":      true,
	"NEXQLOUD_VAULT_TLS_KEY":       true,
	"NEXQLOUD_VAULT_TLS_CERT_B64":  true,
	"NEXQLOUD_VAULT_TLS_KEY_B64":   true,
	"NEXQLOUD_VAULT_CLIENT_CA":     true,
	"NEXQLOUD_VAULT_CLIENT_CA_B64": true,
	"NEXQLOUD_GATE_CA_CERT":        true,
	"NEXQLOUD_GATE_CA_CERT_B64":    true,
	"NEXQLOUD_GATE_CA_KEY":         true,
	"NEXQLOUD_GATE_CA_KEY_B64":     true,
	"NEXQLOUD_SOCKS_ADDR":          true,
	"NEXQLOUD_SOCKS_USER":          true,
	"NEXQLOUD_SOCKS_PASS":          true,
	"NEXQLOUD_CONTROL_TOKEN":       true,
	"NEXQLOUD_CP_INGEST_URL":       true,
	"NEXQLOUD_CP_INGEST_TOKEN":     true,
	"NEXQLOUD_OPERATOR_SEED":       true,
	"NEXQLOUD_NET_IP":              true,
	"NEXQLOUD_NET_IFACE":           true,
	"NEXQLOUD_NET_GW":              true,
	"NEXQLOUD_NET_DNS":             true,
	"NEXQLOUD_DEV":                 true,
	"REKOR_SERVER":                 true,
}

// validateHostSettings refuses any NEXQLOUD_* variable that is not on the
// allowlist, so a host cannot turn on behaviour the measured image does not
// expect.
func validateHostSettings(environ []string) error {
	var unknown []string
	for _, kv := range environ {
		key, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if !strings.HasPrefix(key, "NEXQLOUD_") {
			continue
		}
		if !allowedHostSettings[key] {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("unknown NEXQLOUD_* settings: %s", strings.Join(unknown, ", "))
	}
	return nil
}
