package vault

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
)

// decisionReceipt signs a no-key decision receipt, sets it on the response, and
// returns the raw JSON for the receipt ping.
func (d *Door) decisionReceipt(w http.ResponseWriter, rec StandinRecord, service, method, path string, status int, decision Decision, ruleSetHash, approvalID string) json.RawMessage {
	rcpt, err := d.vault.signDecisionReceipt(rec.AccountID, rec.RuleID, service, method, service, path, status, decision, ruleSetHash, rec.AgentID, approvalID)
	if err != nil {
		slog.Error("gate: sign decision receipt failed", "error", err)
		return nil
	}
	b, err := json.Marshal(rcpt)
	if err != nil {
		return nil
	}
	w.Header().Set("X-Gate-Receipt", base64.StdEncoding.EncodeToString(b))
	return b
}

const maxGateBodyBytes = 2 << 20

// Door is the gate's entry point: it resolves the stand-in key to an account,
// loads and decrypts the account's rule set, evaluates the call, and on allow
// swaps in-process and forwards. It runs entirely inside the TEE.
type Door struct {
	vault *Vault
}

func NewDoor(v *Vault) *Door {
	return &Door{vault: v}
}

// ServeHTTP handles one gated call. Every HTTP method is forwarded verbatim;
// the stand-in key travels in X-API-Key, the target host/path in X-Gate-Host
// and X-Gate-Path.
func (d *Door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if d.vault.Frozen() {
		http.Error(w, `{"error":"gate is handing over"}`, http.StatusServiceUnavailable)
		return
	}
	rec, ok := d.resolveAccount(w, r)
	if !ok {
		return
	}
	accountID := rec.AccountID

	service := r.Header.Get("X-Gate-Host")
	rawPath := r.Header.Get("X-Gate-Path")
	if rawPath == "" {
		rawPath = "/"
	}
	if service == "" {
		// An outside call names only its stand-in: the host is the one the
		// vault sealed into the key the stand-in points at.
		box, host, berr := d.vault.GetBoxByKeyID(accountID, rec.RuleID)
		if berr != nil || box.KeyID != rec.RuleID {
			raw := d.decisionReceipt(w, rec, "", r.Method, rawPath, http.StatusForbidden, DecisionDeny, "", "")
			writeDecision(w, http.StatusForbidden, DecisionDeny)
			d.vault.PushReceipt(r.Context(), ReceiptPing{AccountID: accountID, AgentID: rec.AgentID, Service: "", Method: r.Method, Path: rawPath, Decision: string(DecisionDeny), Status: http.StatusForbidden, Receipt: raw})
			return
		}
		service = host
	}
	path, err := CanonicalPath(rawPath)
	if err != nil {
		d.decisionReceipt(w, rec, service, r.Method, rawPath, http.StatusBadRequest, DecisionDeny, "", "")
		writeDecision(w, http.StatusBadRequest, DecisionDeny)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxGateBodyBytes+1))
	if err != nil {
		http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
		return
	}
	if len(body) > maxGateBodyBytes {
		http.Error(w, `{"error":"request body too large"}`, http.StatusRequestEntityTooLarge)
		return
	}

	if rec.AgentID != "" && d.vault.AgentBlocked(r.Context(), accountID, rec.AgentID) {
		raw := d.decisionReceipt(w, rec, service, r.Method, path, http.StatusForbidden, DecisionDeny, "", "")
		writeDecision(w, http.StatusForbidden, DecisionDeny)
		d.vault.PushReceipt(r.Context(), ReceiptPing{
			AccountID: accountID,
			AgentID:   rec.AgentID,
			Service:   service,
			Method:    r.Method,
			Path:      path,
			Decision:  string(DecisionDeny),
			Status:    http.StatusForbidden,
			Receipt:   raw,
		})
		return
	}

	// The rules the stand-in points at must belong to the sealed key for this
	// service: a stand-in for one secret can never drive another secret's box.
	if box, berr := d.vault.GetBox(accountID, service); berr != nil || box.KeyID != rec.RuleID {
		raw := d.decisionReceipt(w, rec, service, r.Method, path, http.StatusForbidden, DecisionDeny, "", "")
		writeDecision(w, http.StatusForbidden, DecisionDeny)
		d.vault.PushReceipt(r.Context(), ReceiptPing{AccountID: accountID, AgentID: rec.AgentID, Service: service, Method: r.Method, Path: path, Decision: string(DecisionDeny), Status: http.StatusForbidden, Receipt: raw})
		return
	}
	ruleYAML, err := d.vault.GetRule(r.Context(), rec.RuleID)
	if err != nil {
		// No (or unopenable) rule set: fail closed, with a signed receipt.
		raw := d.decisionReceipt(w, rec, service, r.Method, path, http.StatusForbidden, DecisionDeny, "", "")
		writeDecision(w, http.StatusForbidden, DecisionDeny)
		d.vault.PushReceipt(r.Context(), ReceiptPing{AccountID: accountID, AgentID: rec.AgentID, Service: service, Method: r.Method, Path: path, Decision: string(DecisionDeny), Status: http.StatusForbidden, Receipt: raw})
		return
	}
	ruleSet, err := ParseRules(ruleYAML)
	if err != nil {
		slog.Error("gate rule parse error", "error", err)
		raw := d.decisionReceipt(w, rec, service, r.Method, path, http.StatusForbidden, DecisionDeny, hashBytes(ruleYAML), "")
		writeDecision(w, http.StatusForbidden, DecisionDeny)
		d.vault.PushReceipt(r.Context(), ReceiptPing{AccountID: accountID, AgentID: rec.AgentID, Service: service, Method: r.Method, Path: path, Decision: string(DecisionDeny), RuleSetHash: hashBytes(ruleYAML), Status: http.StatusForbidden, Receipt: raw})
		return
	}
	ruleSetHash := hashBytes(ruleYAML)

	call := Call{
		AccountID: accountID,
		Service:   service,
		Method:    r.Method,
		Path:      path,
		Headers:   forwardHeaders(r.Header),
		Body:      body,
	}

	decision := ruleSet.Evaluate(call)
	var approvalID string
	if decision == DecisionHold {
		outcome, ap, err := d.vault.ResolveHold(r.Context(), accountID, rec.RuleID, service, call.Method, path, body, rec.AgentID)
		if err != nil {
			slog.Error("gate approval hold failed", "error", err)
			http.Error(w, `{"error":"gate approval failed"}`, http.StatusBadGateway)
			return
		}
		approvalID = ap.ID
		switch outcome {
		case ApprovalApproved:
			// A person approved this exact request: it proceeds as allow, once.
			decision = DecisionAllow
		case "denied":
			decision = DecisionDeny
		}
	}
	receiptID := ""
	status := 0
	var rawReceipt json.RawMessage
	switch decision {
	case DecisionAllow:
		result, err := d.vault.Swap(r.Context(), accountID, service, call.Method, service, path, firstHeaders(call.Headers), body, ruleSetHash, rec.AgentID)
		if err != nil {
			slog.Error("gate swap failed", "error", err)
			http.Error(w, `{"error":"gate upstream failed"}`, http.StatusBadGateway)
			return
		}
		status = result.Status
		if id, ok := result.Receipt.Package["receipt_id"].(string); ok {
			receiptID = id
		}
		if b, err := json.Marshal(result.Receipt); err == nil {
			rawReceipt = b
		}
		writeSwapResult(w, result)
	case DecisionHold:
		status = http.StatusPreconditionRequired
		rawReceipt = d.decisionReceipt(w, rec, service, r.Method, path, status, DecisionHold, ruleSetHash, approvalID)
		writeDecisionApproval(w, status, DecisionHold, approvalID)
	case DecisionLimit:
		status = http.StatusTooManyRequests
		rawReceipt = d.decisionReceipt(w, rec, service, r.Method, path, status, DecisionLimit, ruleSetHash, approvalID)
		writeDecision(w, status, DecisionLimit)
	case DecisionStopped:
		status = http.StatusLocked
		rawReceipt = d.decisionReceipt(w, rec, service, r.Method, path, status, DecisionStopped, ruleSetHash, approvalID)
		writeDecision(w, status, DecisionStopped)
	default:
		status = http.StatusForbidden
		rawReceipt = d.decisionReceipt(w, rec, service, r.Method, path, status, DecisionDeny, ruleSetHash, approvalID)
		writeDecisionApproval(w, status, DecisionDeny, approvalID)
	}
	d.vault.PushReceipt(r.Context(), ReceiptPing{
		AccountID:   accountID,
		AgentID:     rec.AgentID,
		Service:     service,
		Method:      r.Method,
		Path:        path,
		Decision:    string(decision),
		RuleSetHash: ruleSetHash,
		ReceiptID:   receiptID,
		ApprovalID:  approvalID,
		Status:      status,
		Receipt:     rawReceipt,
	})
}

func (d *Door) resolveAccount(w http.ResponseWriter, r *http.Request) (StandinRecord, bool) {
	key := r.Header.Get("X-API-Key")
	if key == "" {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return StandinRecord{}, false
	}
	rec, err := d.vault.LookupStandin(r.Context(), key)
	if err != nil {
		slog.Warn("gate unknown stand-in key")
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return StandinRecord{}, false
	}
	return rec, true
}

func firstHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vv := range h {
		if len(vv) > 0 {
			out[k] = vv[0]
		}
	}
	return out
}

func hashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeDecision(w http.ResponseWriter, code int, d Decision) {
	writeDecisionApproval(w, code, d, "")
}

func writeDecisionApproval(w http.ResponseWriter, code int, d Decision, approvalID string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	out := map[string]string{"decision": string(d)}
	if approvalID != "" {
		out["approval_id"] = approvalID
	}
	_ = json.NewEncoder(w).Encode(out)
}

func writeSwapResult(w http.ResponseWriter, result SwapResult) {
	for k, v := range result.Headers {
		w.Header().Set(k, v)
	}
	if result.ReceiptError != "" {
		w.Header().Set("X-Gate-Receipt-Error", "signing-failed")
	}
	if receiptJSON, err := json.Marshal(result.Receipt); err == nil {
		w.Header().Set("X-Gate-Receipt", base64.StdEncoding.EncodeToString(receiptJSON))
	}
	w.WriteHeader(result.Status)
	_, _ = w.Write(result.Body)
}

func forwardHeaders(src http.Header) http.Header {
	dst := make(http.Header, len(src))
	for k, vv := range src {
		if isSkippedForwardHeader(k) {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
	return dst
}

func isSkippedForwardHeader(k string) bool {
	switch k {
	case "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade",
		"Host", "Content-Length", "Authorization",
		"X-Api-Key", "X-Gate-Host", "X-Gate-Path":
		return true
	}
	return false
}
