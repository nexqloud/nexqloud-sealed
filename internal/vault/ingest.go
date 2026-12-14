package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"time"
)

// ReceiptPing is what the gate tells the control plane about one decision, so
// Activity can show it without any manual bridge.
type ReceiptPing struct {
	AccountID   string    `json:"account_id"`
	Service     string    `json:"service"`
	Method      string    `json:"method"`
	Path        string    `json:"path"`
	Decision    string    `json:"decision"`
	RuleSetHash string    `json:"rule_set_hash"`
	ReceiptID   string    `json:"receipt_id"`
	// ApprovalID links a held call's record to the approval that decides it.
	ApprovalID string `json:"approval_id,omitempty"`
	// AgentID is the agent that made the call, when the stand-in named one.
	AgentID string `json:"agent_id,omitempty"`
	Status     int    `json:"status"`
	Timestamp   time.Time `json:"timestamp"`
	// Receipt is the full signed SwapReceipt (package + signature + attestation)
	// for an allowed call, so Activity can show and verify it later.
	Receipt json.RawMessage `json:"receipt,omitempty"`
}

func (v *Vault) SetIngest(url, token string) {
	v.ingestMu.Lock()
	v.ingestURL = url
	v.ingestToken = token
	v.ingestMu.Unlock()
}

// PushReceipt posts one decision to the control plane. Best-effort: the call
// path never waits on it and a failure is logged, not returned.
func (v *Vault) PushReceipt(ctx context.Context, ping ReceiptPing) {
	v.ingestMu.Lock()
	url, token := v.ingestURL, v.ingestToken
	v.ingestMu.Unlock()
	if url == "" {
		return
	}
	if ping.Timestamp.IsZero() {
		ping.Timestamp = time.Now().UTC()
	}
	body, err := json.Marshal(ping)
	if err != nil {
		return
	}
	go func() {
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(pctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			slog.Warn("gate receipt push: request", "error", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Ingest-Token", token)
		resp, err := v.ingestClient.Do(req)
		if err != nil {
			slog.Warn("gate receipt push failed", "error", err)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			slog.Warn("gate receipt push rejected", "status", resp.StatusCode)
		}
	}()
}
