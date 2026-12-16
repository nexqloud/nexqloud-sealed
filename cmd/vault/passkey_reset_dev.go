//go:build !sealedprod

package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
)

// Development-only passkey reset. Compiled out of production builds.
func registerPasskeyReset(mux *http.ServeMux, srv *server) {
	mux.HandleFunc("/v1/passkeys/reset", srv.requireReady(requireControlToken(srv.handlePasskeyReset)))
}

func (s *server) handlePasskeyReset(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(os.Getenv("NEXQLOUD_ALLOW_PASSKEY_RESET")) != "1" {
		http.Error(w, "passkey reset is disabled", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AccountID string `json:"account_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.AccountID == "" {
		http.Error(w, "account_id is required", http.StatusBadRequest)
		return
	}
	if err := s.vault.ClearPasskeys(req.AccountID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	log.Printf("passkey reset: cleared passkeys for %s", req.AccountID)
	w.WriteHeader(http.StatusNoContent)
}
