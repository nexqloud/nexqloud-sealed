package main

import (
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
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
	door  *vault.Door
	ready atomic.Bool
}

func main() {
	dev := flag.Bool("dev", devmode.Enabled(), "allow dev fallbacks (or set NEXQLOUD_DEV=1)")
	addr := flag.String("addr", envOr("NEXQLOUD_VAULT_ADDR", defaultAddr), "listen address")
	flag.Parse()

	if *dev && devmode.CompiledOut() {
		log.Fatal("dev mode is compiled out of this build")
	}
	if *dev {
		_ = os.Setenv("NEXQLOUD_DEV", "1")
	}
	if err := validateHostSettings(os.Environ()); err != nil {
		log.Fatalf("host settings refused: %v", err)
	}

	srv := &server{}
	publicMux := http.NewServeMux()
	publicMux.HandleFunc("/health", srv.handleHealth)
	publicMux.HandleFunc("/attest", srv.handleAttest)

	controlMux := http.NewServeMux()
	controlMux.HandleFunc("/v1/keys", srv.requireReady(requireControlToken(srv.handleKeys)))
	controlMux.HandleFunc("/v1/rules", srv.requireReady(requireControlToken(srv.handleRules)))
	controlMux.HandleFunc("/v1/standins", srv.requireReady(requireControlToken(srv.handleStandins)))
	controlMux.HandleFunc("/v1/standins/replace", srv.requireReady(requireControlToken(srv.handleStandinsReplace)))
	controlMux.HandleFunc("/v1/gate-keys", srv.requireReady(requireControlToken(srv.handleGateKeys)))
	controlMux.HandleFunc("/v1/agents/blocked", srv.requireReady(requireControlToken(srv.handleAgentBlocked)))
	controlMux.HandleFunc("/v1/action-challenge", srv.requireReady(requireControlToken(srv.handleActionChallenge)))
	controlMux.HandleFunc("/v1/approvals", srv.requireReady(requireControlToken(srv.handleApprovals)))
	controlMux.HandleFunc("/v1/approvals/decide", srv.requireReady(requireControlToken(srv.handleApprovalDecide)))
	controlMux.Handle("/gate", srv.requireReady(requireControlToken(srv.handleGate)))
	controlMux.HandleFunc("/v1/chipsecrets", srv.requireReady(requireControlToken(srv.handleChipSecrets)))
	controlMux.HandleFunc("/v1/tls/cert", srv.requireReady(requireControlToken(srv.handleTLSCert)))
	controlMux.HandleFunc("/v1/tls/public-csr", srv.requireReady(requireControlToken(srv.handlePublicCSR)))
	controlMux.HandleFunc("/v1/tls/public-cert", srv.requireReady(requireControlToken(srv.handlePublicCert)))
	controlMux.HandleFunc("/v1/passkeys", srv.requireReady(requireControlToken(srv.handlePasskeys)))
	controlMux.HandleFunc("/v1/state/status", srv.requireReady(requireControlToken(srv.handleStateStatus)))
	registerPasskeyReset(controlMux, srv)
	controlMux.HandleFunc("/v1/handoff/challenge", srv.requireReady(requireControlToken(srv.handleHandoffChallenge)))
	controlMux.HandleFunc("/v1/handoff/claim", srv.requireReady(requireControlToken(srv.handleHandoffClaim)))
	controlMux.HandleFunc("/v1/handoff/pull", srv.requireReady(requireControlToken(srv.handleHandoffPull)))
	controlMux.HandleFunc("/v1/handoff/unfreeze", srv.requireReady(requireControlToken(srv.handleHandoffUnfreeze)))

	mainMux := publicMux
	controlAddr := strings.TrimSpace(os.Getenv("NEXQLOUD_VAULT_CONTROL_ADDR"))
	if controlAddr == "" {
		// Single listener: control routes stay on the main mux but always
		// require the control token.
		mainMux = mergeMux(publicMux, controlMux)
	} else {
		go func() {
			s := &http.Server{Addr: controlAddr, Handler: controlMux}
			log.Printf("sealed-vault control listening on %s (internal only)", controlAddr)
			log.Fatal(s.ListenAndServe())
		}()
	}

	v, err := vault.New()
	if err != nil {
		log.Fatalf("init vault: %v", err)
	}
	srv.vault = v
	srv.door = vault.NewDoor(v)
	if ingestURL := strings.TrimSpace(os.Getenv("NEXQLOUD_CP_INGEST_URL")); ingestURL != "" {
		v.SetIngest(ingestURL, strings.TrimSpace(os.Getenv("NEXQLOUD_CP_INGEST_TOKEN")))
		log.Printf("gate receipts pushed to %s", ingestURL)
	}
	hosts := strings.Split(strings.TrimSpace(os.Getenv("NEXQLOUD_VAULT_HOST")), ",")
	chipSecrets, err := v.EnsureChipSecrets(hosts)
	if err != nil {
		log.Fatalf("chip secrets: %v", err)
	}
	log.Printf("chip secrets ready: gate_ca=%v tls_cert=%v", chipSecrets.GateCACertPEM != "", chipSecrets.TLSCertPEM != "")

	publicHost := vault.PublicHost()
	if publicHost != "" {
		if err := v.EnsurePublicTLSKey(); err != nil {
			log.Fatalf("public tls key: %v", err)
		}
	}

	tlsConfig, _, err := loadTLSConfig(v)
	if err != nil {
		log.Fatalf("tls config: %v", err)
	}

	go func() {
		s := &http.Server{Addr: *addr, Handler: mainMux, TLSConfig: tlsConfig}
		log.Printf("sealed-vault listening on %s (tls=%v)", *addr, tlsConfig != nil)
		if tlsConfig != nil {
			log.Fatal(s.ListenAndServeTLS("", ""))
		}
		log.Fatal(s.ListenAndServe())
	}()

	publicAddr := strings.TrimSpace(os.Getenv("NEXQLOUD_GATE_PUBLIC_ADDR"))
	if publicAddr != "" {
		if publicHost == "" {
			log.Fatal("NEXQLOUD_GATE_PUBLIC_HOST is required with NEXQLOUD_GATE_PUBLIC_ADDR")
		}
		publicSrv := &http.Server{
			Addr:      publicAddr,
			Handler:   vault.NewPublicListener(srv.door, publicHost, http.HandlerFunc(srv.handleHealth), http.HandlerFunc(srv.handleAttest)),
			TLSConfig: v.PublicListenerTLSConfig(),
		}
		go func() {
			log.Printf("sealed-vault public listening on %s", publicAddr)
			log.Fatal(publicSrv.ListenAndServeTLS("", ""))
		}()
	}
	if err := startSOCKS(srv.door, v); err != nil {
		log.Fatalf("socks5: %v", err)
	}
	srv.ready.Store(true)
	log.Printf("sealed-vault ready (dev=%v, measurement=%s)", devmode.Enabled(), v.Measurement())
	select {}
}

// startSOCKS runs the SOCKS5 listener the agent's traffic reaches (via E2B's
// egressProxy). Off unless NEXQLOUD_SOCKS_ADDR and the gate CA are set.
func startSOCKS(door *vault.Door, v *vault.Vault) error {
	addr := strings.TrimSpace(os.Getenv("NEXQLOUD_SOCKS_ADDR"))
	if addr == "" {
		return nil
	}
	caCert, caKey, err := v.GateCAKeyPair()
	if err != nil {
		return fmt.Errorf("gate CA from chip store: %w", err)
	}
	ca, err := vault.NewGateCA(caCert, caKey)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	socks := vault.NewSOCKS(ca, door,
		strings.TrimSpace(os.Getenv("NEXQLOUD_SOCKS_USER")),
		strings.TrimSpace(os.Getenv("NEXQLOUD_SOCKS_PASS")))
	log.Printf("sealed-vault socks5 listening on %s", addr)
	go func() { log.Fatal(socks.Serve(ln)) }()
	return nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// requireControlToken guards every control-plane endpoint
// (/v1/* and the legacy /gate door): the caller must present the shared secret
// in X-Control-Token. With no token configured the endpoint refuses (fail closed).
func requireControlToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		want := strings.TrimSpace(os.Getenv("NEXQLOUD_CONTROL_TOKEN"))
		if want == "" {
			http.Error(w, "control token not configured", http.StatusServiceUnavailable)
			return
		}
		got := strings.TrimSpace(r.Header.Get("X-Control-Token"))
		if got == "" {
			got = strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// mergeMux serves public routes plus control routes on one listener.
func mergeMux(public, control *http.ServeMux) *http.ServeMux {
	out := http.NewServeMux()
	out.Handle("/", public)
	for _, path := range []string{"/v1/keys", "/v1/rules", "/v1/standins", "/v1/standins/replace", "/v1/gate-keys", "/v1/agents/blocked", "/v1/action-challenge", "/v1/approvals", "/v1/approvals/decide", "/v1/chipsecrets", "/v1/tls/cert", "/v1/tls/public-csr", "/v1/tls/public-cert", "/v1/passkeys", "/v1/passkeys/reset", "/v1/state/status", "/v1/handoff/challenge", "/v1/handoff/claim", "/v1/handoff/pull", "/v1/handoff/unfreeze", "/gate"} {
		p := path
		out.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			control.ServeHTTP(w, r)
		})
	}
	return out
}

// loadTLSConfig turns on HTTPS (and, with a client CA, mTLS) for the vault. No
// TLS env means plain HTTP, which is the dev/POC posture. Certs arrive either as
// file paths (<VAR>) or base64 (<VAR>_B64) — the base64 form is what a Kata SNP
// guest uses, since shared_fs=none cannot mount host files.
func loadTLSConfig(v *vault.Vault) (*tls.Config, bool, error) {
	caPEM, err := certMaterial("NEXQLOUD_VAULT_CLIENT_CA", "NEXQLOUD_VAULT_CLIENT_CA_B64")
	if err != nil {
		return nil, false, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	// The TLS key lives in the chip and the signed cert is attached after boot
	// (via /v1/tls/cert or the control plane restoring chip secrets), so the
	// certificate is resolved per handshake.
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		certPEM, keyPEM, err := v.TLSKeyPair()
		if err != nil {
			return nil, fmt.Errorf("tls key from chip store: %w", err)
		}
		if len(certPEM) == 0 || len(keyPEM) == 0 {
			return nil, fmt.Errorf("no signed TLS certificate attached yet")
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("tls cert/key: %w", err)
		}
		return &cert, nil
	}
	mtls := false
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, false, fmt.Errorf("client CA has no certificates")
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
		mtls = true
	}
	return cfg, mtls, nil
}

func certMaterial(pathEnv, b64Env string) ([]byte, error) {
	if b64 := strings.TrimSpace(os.Getenv(b64Env)); b64 != "" {
		return base64.StdEncoding.DecodeString(b64)
	}
	if path := strings.TrimSpace(os.Getenv(pathEnv)); path != "" {
		return os.ReadFile(path)
	}
	return nil, nil
}

// GET returns the wrapped gate secrets + public certs/CSR; POST imports them
// (control plane stores and re-pushes them so a restarted vault keeps the CA).
func (s *server) handleChipSecrets(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(s.vault.ChipSecrets())
	case http.MethodPost:
		var sec vault.ChipSecrets
		if err := json.NewDecoder(r.Body).Decode(&sec); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := s.vault.ImportChipSecrets(sec); err != nil {
			log.Printf("import chip secrets: %v", err)
			http.Error(w, "could not import chip secrets", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// POST /v1/action-challenge {account_id, action, ...payload} issues a one-time
// challenge for unblocking an agent or adding a passkey.
func (s *server) handleActionChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AccountID string         `json:"account_id"`
		Action    string         `json:"action"`
		AgentID   string         `json:"agent_id"`
		Blocked   bool           `json:"blocked"`
		Passkey   *vault.Passkey `json:"passkey"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.AccountID == "" || req.Action == "" {
		http.Error(w, "account_id and action are required", http.StatusBadRequest)
		return
	}
	var fields map[string]any
	switch req.Action {
	case "agent_blocked":
		if req.AgentID == "" {
			http.Error(w, "agent_id is required", http.StatusBadRequest)
			return
		}
		fields = map[string]any{"account_id": req.AccountID, "agent_id": req.AgentID, "blocked": req.Blocked}
	case "passkey_add":
		if req.Passkey == nil || req.Passkey.ID == "" || req.Passkey.PublicKey == "" {
			http.Error(w, "passkey is required", http.StatusBadRequest)
			return
		}
		fields = map[string]any{
			"account_id": req.AccountID,
			"passkey": map[string]any{
				"id": req.Passkey.ID, "public_key": req.Passkey.PublicKey, "sign_count": req.Passkey.SignCount,
			},
		}
	default:
		http.Error(w, "unsupported action", http.StatusBadRequest)
		return
	}
	nonce, challenge, err := s.vault.IssueActionChallenge(req.AccountID, req.Action, fields)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"nonce": nonce, "challenge": challenge})
}

// POST /v1/passkeys {account_id, passkey, assertion} adds/replaces a passkey
// (needs an assertion from an existing passkey; the first ones come sealed in
// the first envelope).
func (s *server) handlePasskeys(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		accountID := strings.TrimSpace(r.URL.Query().Get("account_id"))
		if accountID == "" {
			http.Error(w, "account_id is required", http.StatusBadRequest)
			return
		}
		list, err := s.vault.ListPasskeys(accountID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		type item struct {
			ID        string `json:"id"`
			Label     string `json:"label,omitempty"`
			SignCount uint32 `json:"sign_count"`
		}
		out := make([]item, 0, len(list))
		for _, p := range list {
			out = append(out, item{ID: p.ID, Label: p.Label, SignCount: p.SignCount})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"passkeys": out})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AccountID        string          `json:"account_id"`
		Passkey          vault.Passkey   `json:"passkey"`
		Assertion        vault.Assertion `json:"assertion"`
		Nonce            string          `json:"nonce"`
		RecoveryCodeHash string          `json:"recovery_code_hash"`
		NewRecoveryHash  string          `json:"new_recovery_code_hash"`
		NewPasskeys      []vault.Passkey `json:"new_passkeys"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.AccountID == "" {
		http.Error(w, "account_id is required", http.StatusBadRequest)
		return
	}
	if req.RecoveryCodeHash != "" {
		if err := s.vault.ResetPasskeysWithRecovery(req.AccountID, req.NewPasskeys, req.RecoveryCodeHash, req.NewRecoveryHash); err != nil {
			log.Printf("recovery reset refused: %v", err)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := s.vault.AddPasskeyOneShot(r.Context(), req.AccountID, req.Passkey, req.Nonce, req.Assertion); err != nil {
		log.Printf("add passkey refused: %v", err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Handoff endpoints: a new measured vault proves itself to this one and
// receives the re-wrapped seeds + gate secrets (POST /v1/handoff/pull runs the
// newcomer side).
func (s *server) handleHandoffChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nonce, err := s.vault.IssueHandoffChallenge()
	if err != nil {
		http.Error(w, "could not issue challenge", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"nonce": nonce})
}

func (s *server) handleHandoffClaim(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req vault.HandoffRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	resp, err := s.vault.PrepareHandoff(req)
	if err != nil {
		log.Printf("handoff claim refused: %v", err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *server) handleHandoffUnfreeze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.vault.Unfreeze()
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleHandoffPull(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		OldURL          string          `json:"old_url"`
		ControlToken    string          `json:"control_token"`
		ReleaseManifest string          `json:"release_manifest"`
		ReleaseBundle   json.RawMessage `json:"release_bundle"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.ControlToken == "" {
		req.ControlToken = strings.TrimSpace(os.Getenv("NEXQLOUD_CONTROL_TOKEN"))
	}
	if err := s.vault.PullHandoff(r.Context(), req.OldURL, req.ControlToken, req.ReleaseManifest, req.ReleaseBundle); err != nil {
		log.Printf("handoff pull failed: %v", err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// POST /v1/tls/cert {cert_pem} attaches a signed TLS cert to the chip-held key.
func (s *server) handleTLSCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		CertPEM string `json:"cert_pem"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := s.vault.SetTLSCert(req.CertPEM); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handlePublicCSR(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	csrPEM, err := s.vault.PublicTLSCSR()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	_, _ = w.Write(csrPEM)
}

func (s *server) handlePublicCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := s.vault.SetPublicTLSCert(string(body)); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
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
	out := map[string]any{"status": status, "boot_id": s.vault.BootID()}
	if used, capacity, full, failed, ok := s.vault.DiskUsage(); ok {
		out["disk_used_bytes"] = used
		out["disk_capacity_bytes"] = capacity
		out["disk_full"] = full
		out["disk_failed"] = failed
	}
	_ = json.NewEncoder(w).Encode(out)
}

// handleStateStatus lists the ids the vault holds (no secret values) so the
// control plane can repair only what is missing.
func (s *server) handleStateStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st, err := s.vault.Status()
	if err != nil {
		log.Printf("state status: %v", err)
		http.Error(w, "could not read state status", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(st)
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
	nonceHex := strings.TrimSpace(r.URL.Query().Get("nonce"))
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil || len(nonce) != 32 {
		http.Error(w, "nonce query parameter must be 32 bytes of hex", http.StatusBadRequest)
		return
	}
	att, err := s.vault.Attestation(nonce)
	if err != nil {
		log.Printf("attest: %v", err)
		http.Error(w, "attestation failed", http.StatusInternalServerError)
		return
	}
	// Public, read by the customer's browser directly (cross-origin) before sealing.
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(att)
}

func (s *server) handleKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		var req struct {
			AccountID string `json:"account_id"`
			KeyID     string `json:"key_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if req.AccountID == "" || req.KeyID == "" {
			http.Error(w, "account_id and key_id are required", http.StatusBadRequest)
			return
		}
		if err := s.vault.DeleteKey(r.Context(), req.AccountID, req.KeyID); err != nil {
			log.Printf("delete key: %v", err)
			http.Error(w, "could not delete key", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AccountID   string `json:"account_id"`
		Service     string `json:"service"`
		Ciphertext  string `json:"ciphertext"`
		KeyID       string `json:"key_id"`
		LockedBox   string `json:"locked_box"`
		WrappedSeed string `json:"wrapped_seed"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.AccountID == "" || req.Service == "" {
		http.Error(w, "account_id and service are required", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if req.LockedBox != "" || req.WrappedSeed != "" {
		keyID, storedSeed, err := s.vault.ImportLockedBox(req.AccountID, req.Service, req.KeyID, req.LockedBox, req.WrappedSeed)
		if err != nil {
			log.Printf("import locked box: %v", err)
			http.Error(w, "could not import locked box", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"key_id": keyID, "wrapped_seed": storedSeed})
		return
	}
	if req.Ciphertext == "" {
		http.Error(w, "ciphertext, or locked_box + wrapped_seed, is required", http.StatusBadRequest)
		return
	}
	envelope, err := base64.StdEncoding.DecodeString(req.Ciphertext)
	if err != nil {
		http.Error(w, "ciphertext must be base64", http.StatusBadRequest)
		return
	}
	keyID, lockedBox, wrappedSeed, err := s.vault.SealKeyLocked(req.AccountID, req.Service, envelope, req.KeyID)
	if err != nil {
		log.Printf("seal key: %v", err)
		http.Error(w, "could not seal key", http.StatusBadRequest)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{
		"key_id":       keyID,
		"locked_box":   lockedBox,
		"wrapped_seed": wrappedSeed,
	})
}

// handleGate is the door: the agent's entry point. The stand-in key and target
// travel in headers; the door resolves, enforces and swaps all inside the TEE.
func (s *server) handleGate(w http.ResponseWriter, r *http.Request) {
	s.door.ServeHTTP(w, r)
}

// handleRules seals an account's active rule set (YAML) and writes it to the
// store. POC-only ingestion: in the target the control plane writes the shared
// store directly.
func (s *server) handleRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AccountID string `json:"account_id"`
		RuleID    string `json:"rule_id"`
		Rule      string `json:"rule"`
		RuleProof *struct {
			Version   int             `json:"version"`
			Assertion vault.Assertion `json:"assertion"`
		} `json:"rule_proof"`
		Version   int             `json:"version"`
		Assertion vault.Assertion `json:"assertion"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	ruleID := req.RuleID
	if ruleID == "" {
		ruleID = req.AccountID
	}
	if ruleID == "" || req.Rule == "" {
		http.Error(w, "account_id or rule_id, and rule, are required", http.StatusBadRequest)
		return
	}
	if _, err := vault.ParseRules([]byte(req.Rule)); err != nil {
		http.Error(w, "invalid rule: "+err.Error(), http.StatusBadRequest)
		return
	}
	accountID := req.AccountID
	if owner, err := s.vault.KeyOwner(ruleID); err == nil && owner != "" {
		if accountID != "" && accountID != owner {
			http.Error(w, "rule id belongs to another account", http.StatusForbidden)
			return
		}
		accountID = owner
	} else if ruleID != accountID || s.vault.HasPasskeys(accountID) || devmode.CompiledOut() {
		// A rule id that is not a sealed key's id is only allowed for legacy
		// account-keyed rule sets on non-production builds without passkeys.
		http.Error(w, "rule id has no sealed key", http.StatusForbidden)
		return
	}
	if s.vault.HasPasskeys(accountID) {
		version, assertion := req.Version, req.Assertion
		if req.RuleProof != nil {
			version, assertion = req.RuleProof.Version, req.RuleProof.Assertion
		}
		if assertion.CredentialID == "" && version == 0 && vault.RulesAreRestrictive([]byte(req.Rule)) {
			// Pause: an unsigned restrictive rule (deny-all) is allowed so an
			// operator can always stop calls without a passkey. It does not
			// advance the signed rule version, so resuming still needs one.
			if err := s.vault.SetPausedRule(r.Context(), ruleID, []byte(req.Rule)); err != nil {
				if errors.Is(err, vault.ErrNotSaved) {
					log.Printf("pause rule active, not saved yet: %v", err)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusAccepted)
					_ = json.NewEncoder(w).Encode(map[string]string{"status": "active, not saved yet"})
					return
				}
				log.Printf("pause rule refused: %v", err)
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err := s.vault.SetSignedRule(r.Context(), accountID, ruleID, req.Rule, version, assertion); err != nil {
			log.Printf("signed rule refused: %v", err)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := s.vault.SetRule(r.Context(), ruleID, []byte(req.Rule)); err != nil {
		log.Printf("set rule: %v", err)
		http.Error(w, "could not set rule", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleStandins records a stand-in (gate) key's fingerprint -> account mapping.
// POC-only ingestion, as with handleRules.
func (s *server) handleStandins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AccountID  string `json:"account_id"`
		RuleID     string `json:"rule_id"`
		StandinKey string `json:"standin_key"`
		AgentID    string `json:"agent_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.AccountID == "" || req.StandinKey == "" {
		http.Error(w, "account_id and standin_key are required", http.StatusBadRequest)
		return
	}
	if err := s.vault.RegisterStandin(r.Context(), req.StandinKey, req.AccountID, req.RuleID, req.AgentID); err != nil {
		log.Printf("register standin: %v", err)
		http.Error(w, "could not register stand-in", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleStandinsReplace registers the new stand-ins for a rule id and retires
// every other stand-in of that key, all or nothing.
func (s *server) handleStandinsReplace(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AccountID string `json:"account_id"`
		RuleID    string `json:"rule_id"`
		Standins  []struct {
			Key     string `json:"key"`
			AgentID string `json:"agent_id"`
		} `json:"standins"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.AccountID == "" || len(req.Standins) == 0 {
		http.Error(w, "account_id and standins are required", http.StatusBadRequest)
		return
	}
	keys := make([]vault.StandinKey, 0, len(req.Standins))
	for _, st := range req.Standins {
		if strings.TrimSpace(st.Key) == "" {
			http.Error(w, "stand-in key is required", http.StatusBadRequest)
			return
		}
		keys = append(keys, vault.StandinKey{Key: st.Key, AgentID: st.AgentID})
	}
	if err := s.vault.ReplaceStandins(r.Context(), req.AccountID, req.RuleID, keys); err != nil {
		log.Printf("replace stand-ins: %v", err)
		if errors.Is(err, vault.ErrStandinRetired) {
			http.Error(w, "stand-in key retired", http.StatusConflict)
			return
		}
		http.Error(w, "could not replace stand-ins", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleGateKeys replaces an agent's complete set of gate keys. Hashes left
// out are revoked and tombstoned. PUT /v1/gate-keys
// {account_id, agent_id, keys: [{hash, valid_until, allowed_networks}]}
func (s *server) handleGateKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AccountID string               `json:"account_id"`
		AgentID   string               `json:"agent_id"`
		Keys      []vault.GateKeyInput `json:"keys"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.AccountID == "" || req.AgentID == "" {
		http.Error(w, "account_id and agent_id are required", http.StatusBadRequest)
		return
	}
	if err := s.vault.ReplaceGateKeys(r.Context(), req.AccountID, req.AgentID, req.Keys); err != nil {
		log.Printf("replace gate keys: %v", err)
		switch {
		case errors.Is(err, vault.ErrGateKeyRetired):
			http.Error(w, "gate key retired", http.StatusConflict)
		case strings.HasPrefix(err.Error(), "vault: gate key hash"), strings.HasPrefix(err.Error(), "vault: duplicate"), strings.HasPrefix(err.Error(), "vault: invalid"), strings.HasPrefix(err.Error(), "vault: account"):
			http.Error(w, err.Error(), http.StatusBadRequest)
		case strings.HasPrefix(err.Error(), "vault: gate key expiry"), strings.HasPrefix(err.Error(), "vault: gate key hash belongs"):
			http.Error(w, err.Error(), http.StatusConflict)
		default:
			http.Error(w, "could not replace gate keys", http.StatusInternalServerError)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleAgentBlocked records whether an agent's calls are refused at the door.
// PUT /v1/agents/blocked {account_id, agent_id, blocked}
func (s *server) handleAgentBlocked(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AccountID string          `json:"account_id"`
		AgentID   string          `json:"agent_id"`
		Blocked   bool            `json:"blocked"`
		Assertion vault.Assertion `json:"assertion"`
		Nonce     string          `json:"nonce"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.AccountID == "" || req.AgentID == "" {
		http.Error(w, "account_id and agent_id are required", http.StatusBadRequest)
		return
	}
	if !req.Blocked && s.vault.HasPasskeys(req.AccountID) {
		if err := s.vault.VerifyAgentBlockedOneShot(r.Context(), req.AccountID, req.AgentID, req.Blocked, req.Nonce, req.Assertion); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
	}
	if err := s.vault.SetAgentBlocked(r.Context(), req.AccountID, req.AgentID, req.Blocked); err != nil {
		if errors.Is(err, vault.ErrNotSaved) {
			log.Printf("agent block active, not saved yet: %v", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "active, not saved yet"})
			return
		}
		log.Printf("set agent blocked: %v", err)
		http.Error(w, "could not set agent blocked", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleApprovals lists an account's gate approvals (waiting and decided).
// GET /v1/approvals?account_id=...
func (s *server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	account := strings.TrimSpace(r.URL.Query().Get("account_id"))
	if account == "" {
		http.Error(w, "account_id is required", http.StatusBadRequest)
		return
	}
	list, err := s.vault.ListApprovals(r.Context(), account)
	if err != nil {
		log.Printf("list approvals: %v", err)
		http.Error(w, "could not list approvals", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"approvals": list})
}

// handleApprovalDecide records a person's approve/refuse for a waiting approval.
// POST /v1/approvals/decide {account_id, approval_id, decision, decided_by}
func (s *server) handleApprovalDecide(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AccountID  string          `json:"account_id"`
		ApprovalID string          `json:"approval_id"`
		Decision   string          `json:"decision"`
		DecidedBy  string          `json:"decided_by"`
		Assertion  vault.Assertion `json:"assertion"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.AccountID == "" || req.ApprovalID == "" {
		http.Error(w, "account_id and approval_id are required", http.StatusBadRequest)
		return
	}
	if req.Decision == "approve" && s.vault.HasPasskeys(req.AccountID) {
		if err := s.vault.VerifyApprovalDecision(req.AccountID, req.ApprovalID, req.Decision, req.Assertion); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
	}
	ap, err := s.vault.DecideApproval(r.Context(), req.AccountID, req.ApprovalID, req.Decision, req.DecidedBy)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, vault.ErrApprovalNotFound):
			status = http.StatusNotFound
		case errors.Is(err, vault.ErrApprovalDecided), errors.Is(err, vault.ErrApprovalExpired):
			status = http.StatusConflict
		default:
			if strings.Contains(err.Error(), "decision must be") {
				status = http.StatusBadRequest
			}
		}
		http.Error(w, err.Error(), status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ap)
}
