package main

import "testing"

func TestValidateHostSettings(t *testing.T) {
	ok := []string{
		"NEXQLOUD_VAULT_ADDR=:18080",
		"NEXQLOUD_SOCKS_ADDR=:11080",
		"NEXQLOUD_CONTROL_TOKEN=abc",
		"PATH=/bin",
		"HOME=/root",
	}
	if err := validateHostSettings(ok); err != nil {
		t.Fatalf("allowed settings refused: %v", err)
	}
	bad := append(append([]string{}, ok...), "NEXQLOUD_DEBUG_RULES=1")
	if err := validateHostSettings(bad); err == nil {
		t.Fatal("unknown NEXQLOUD_* setting must stop the boot")
	}
}
