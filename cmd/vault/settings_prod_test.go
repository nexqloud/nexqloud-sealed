//go:build sealedprod

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProductionRefusesPasskeyResetSetting(t *testing.T) {
	if err := validateHostSettings([]string{"NEXQLOUD_ALLOW_PASSKEY_RESET=1"}); err == nil {
		t.Fatal("production build must refuse NEXQLOUD_ALLOW_PASSKEY_RESET")
	}
	mux := http.NewServeMux()
	registerPasskeyReset(mux, &server{})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/passkeys/reset", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("production build must not expose passkey reset, got %d", rec.Code)
	}
}
