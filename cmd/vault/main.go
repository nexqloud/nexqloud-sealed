package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"sync/atomic"

	"nexqloud-sealed/internal/devmode"
	"nexqloud-sealed/internal/vault"
)

const defaultAddr = ":8080"

type server struct {
	vault *vault.Vault
	ready atomic.Bool
}

func main() {
	dev := flag.Bool("dev", devmode.Enabled(), "allow dev fallbacks (or set NEXQLOUD_DEV=1)")
	addr := flag.String("addr", envOr("NEXQLOUD_VAULT_ADDR", defaultAddr), "listen address")
	flag.Parse()

	if *dev {
		_ = os.Setenv("NEXQLOUD_DEV", "1")
	}

	mux := http.NewServeMux()
	srv := &server{}
	mux.HandleFunc("/health", srv.handleHealth)
	mux.HandleFunc("/attest", srv.handleAttest)
	mux.HandleFunc("/v1/keys", srv.requireReady(srv.handleKeys))
	mux.HandleFunc("/v1/swap", srv.requireReady(srv.handleSwap))

	go func() {
		log.Printf("sealed-vault listening on %s (health ready; vault initialising)", *addr)
		log.Fatal(http.ListenAndServe(*addr, mux))
	}()

	v, err := vault.New()
	if err != nil {
		log.Fatalf("init vault: %v", err)
	}
	srv.vault = v
	srv.ready.Store(true)
	log.Printf("sealed-vault ready (dev=%v, measurement=%s)", devmode.Enabled(), v.Measurement())
	select {}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	status := "starting"
	if s.ready.Load() {
		status = "ok"
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"status": status})
}

func (s *server) requireReady(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.ready.Load() {
			http.Error(w, "sealed-vault still starting", http.StatusServiceUnavailable)
			return
		}
		next(w, r)
	}
}

func (s *server) handleAttest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	att, err := s.vault.Attestation()
	if err != nil {
		log.Printf("attest: %v", err)
		http.Error(w, "attestation failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(att)
}

func (s *server) handleKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AccountID  string `json:"account_id"`
		Service    string `json:"service"`
		Ciphertext string `json:"ciphertext"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.AccountID == "" || req.Service == "" || req.Ciphertext == "" {
		http.Error(w, "account_id, service and ciphertext are required", http.StatusBadRequest)
		return
	}
	envelope, err := base64.StdEncoding.DecodeString(req.Ciphertext)
	if err != nil {
		http.Error(w, "ciphertext must be base64", http.StatusBadRequest)
		return
	}
	keyID, err := s.vault.SealKey(req.AccountID, req.Service, envelope)
	if err != nil {
		log.Printf("seal key: %v", err)
		http.Error(w, "could not seal key", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"key_id": keyID})
}

func (s *server) handleSwap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AccountID  string            `json:"account_id"`
		Service    string            `json:"service"`
		Method     string            `json:"method"`
		TargetHost string            `json:"target_host"`
		Path       string            `json:"path"`
		Headers    map[string]string `json:"headers"`
		Body       string            `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.AccountID == "" || req.Service == "" || req.TargetHost == "" {
		http.Error(w, "account_id, service and target_host are required", http.StatusBadRequest)
		return
	}
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	if req.Path == "" {
		req.Path = "/"
	}
	body, err := base64.StdEncoding.DecodeString(req.Body)
	if err != nil {
		http.Error(w, "body must be base64", http.StatusBadRequest)
		return
	}

	result, err := s.vault.Swap(r.Context(), req.AccountID, req.Service, req.Method, req.TargetHost, req.Path, req.Headers, body)
	if err != nil {
		log.Printf("swap: %v", err)
		http.Error(w, "swap failed", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]any{
		"status":           result.Status,
		"response_headers": result.Headers,
		"response_body":    base64.StdEncoding.EncodeToString(result.Body),
		"receipt":          result.Receipt,
	})
}
