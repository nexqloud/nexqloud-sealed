package vault

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
)

// decisionReceipt signs a no-key decision receipt, sets it on the response, and
// returns the raw JSON for the receipt ping.
func (d *Door) decisionReceipt(w http.ResponseWriter, accountID, keyID, agentID, service, method, path string, status int, decision Decision, ruleSetHash, approvalID string) json.RawMessage {
	rcpt, err := d.vault.signDecisionReceipt(accountID, keyID, service, method, service, path, status, decision, ruleSetHash, agentID, approvalID)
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

// Door handles gated calls: it resolves the presented key to an account and
// agent, loads and decrypts the secret's rule set, evaluates the call, and on
// allow swaps in-process and forwards. It runs entirely inside the TEE.
type Door struct {
	vault *Vault
}

func NewDoor(v *Vault) *Door {
	return &Door{vault: v}
}

type caller struct {
	accountID string
	agentID   string
	keyID     string
	gateKey   bool
	networks  []string
}

// ServeHTTP handles one gated call. Every HTTP method is forwarded verbatim;
// the key travels in X-API-Key, the service name in X-Gate-Service (or the
// legacy host in X-Gate-Host), and the path in X-Gate-Path.
func (d *Door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if d.vault.Frozen() {
		http.Error(w, `{"error":"gate is handing over"}`, http.StatusServiceUnavailable)
		return
	}
	c, ok := d.resolveCaller(w, r)
	if !ok {
		return
	}
	accountID := c.accountID
	name := strings.TrimSpace(r.Header.Get("X-Gate-Service"))
	hostHeader := r.Header.Get("X-Gate-Host")
	rawPath := r.Header.Get("X-Gate-Path")
	if rawPath == "" {
		rawPath = "/"
	}
	label := name
	if label == "" {
		label = hostHeader
	}
	deny := func(service string, path string, status int, ruleSetHash, approvalID string) {
		raw := d.decisionReceipt(w, c.accountID, c.keyID, c.agentID, service, r.Method, path, status, DecisionDeny, ruleSetHash, approvalID)
		writeDecision(w, status, DecisionDeny)
		d.vault.PushReceipt(r.Context(), ReceiptPing{
			AccountID: accountID,
			AgentID:   c.agentID,
			Service:   service,
			Method:    r.Method,
			Path:      path,
			Decision:  string(DecisionDeny),
			Status:    status,
			Receipt:   raw,
		})
	}

	path, err := CanonicalPath(rawPath)
	if err != nil {
		deny(label, rawPath, http.StatusBadRequest, "", "")
		return
	}

	if c.agentID != "" && d.vault.AgentBlocked(r.Context(), accountID, c.agentID) {
		deny(label, path, http.StatusForbidden, "", "")
		return
	}

	if c.gateKey {
		if !callerAllowed(c.networks, r.RemoteAddr) {
			deny(name, path, http.StatusForbidden, "", "")
			return
		}
		if name == "" {
			deny("", path, http.StatusForbidden, "", "")
			return
		}
		keyID, err := d.vault.ServiceKeyID(r.Context(), accountID, name)
		if err != nil {
			deny(name, path, http.StatusForbidden, "", "")
			return
		}
		c.keyID = keyID
	}

	box, host, found := d.resolveBox(accountID, c.keyID, hostHeader)
	if !found {
		deny(label, path, http.StatusForbidden, "", "")
		return
	}
	if c.gateKey {
		if box.ServiceName == "" || !strings.EqualFold(box.ServiceName, name) {
			deny(name, path, http.StatusForbidden, "", "")
			return
		}
	} else if name != "" {
		if box.ServiceName == "" || !strings.EqualFold(box.ServiceName, name) {
			deny(name, path, http.StatusForbidden, "", "")
			return
		}
	}
	service := host

	body, err := io.ReadAll(io.LimitReader(r.Body, maxGateBodyBytes+1))
	if err != nil {
		http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
		return
	}
	if len(body) > maxGateBodyBytes {
		http.Error(w, `{"error":"request body too large"}`, http.StatusRequestEntityTooLarge)
		return
	}

	ruleYAML, err := d.vault.GetRule(r.Context(), c.keyID)
	if err != nil {
		deny(service, path, http.StatusForbidden, "", "")
		return
	}
	ruleSet, err := ParseRules(ruleYAML)
	if err != nil {
		slog.Error("gate rule parse error", "error", err)
		deny(service, path, http.StatusForbidden, hashBytes(ruleYAML), "")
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
		outcome, ap, err := d.vault.ResolveHold(r.Context(), accountID, c.keyID, service, call.Method, path, body, c.agentID)
		if err != nil {
			slog.Error("gate approval hold failed", "error", err)
			http.Error(w, `{"error":"gate approval failed"}`, http.StatusBadGateway)
			return
		}
		approvalID = ap.ID
		switch outcome {
		case ApprovalApproved:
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
		result, err := d.vault.SwapByKeyID(r.Context(), accountID, c.keyID, call.Method, service, path, firstHeaders(call.Headers), body, ruleSetHash, c.agentID)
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
		rawReceipt = d.decisionReceipt(w, accountID, c.keyID, c.agentID, service, r.Method, path, status, DecisionHold, ruleSetHash, approvalID)
		writeDecisionApproval(w, status, DecisionHold, approvalID)
	case DecisionLimit:
		status = http.StatusTooManyRequests
		rawReceipt = d.decisionReceipt(w, accountID, c.keyID, c.agentID, service, r.Method, path, status, DecisionLimit, ruleSetHash, approvalID)
		writeDecision(w, status, DecisionLimit)
	case DecisionStopped:
		status = http.StatusLocked
		rawReceipt = d.decisionReceipt(w, accountID, c.keyID, c.agentID, service, r.Method, path, status, DecisionStopped, ruleSetHash, approvalID)
		writeDecision(w, status, DecisionStopped)
	default:
		status = http.StatusForbidden
		rawReceipt = d.decisionReceipt(w, accountID, c.keyID, c.agentID, service, r.Method, path, status, DecisionDeny, ruleSetHash, approvalID)
		writeDecisionApproval(w, status, DecisionDeny, approvalID)
	}
	d.vault.PushReceipt(r.Context(), ReceiptPing{
		AccountID:   accountID,
		AgentID:     c.agentID,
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

// resolveBox loads the sealed box by key id. A legacy box without a key-id
// record is still reachable through the host the caller named, as long as the
// sealed key id matches.
func (d *Door) resolveBox(accountID, keyID, hostHeader string) (boxRecord, string, bool) {
	if keyID == "" {
		return boxRecord{}, "", false
	}
	box, host, err := d.vault.GetBoxByKeyID(accountID, keyID)
	if err != nil {
		if hostHeader == "" {
			return boxRecord{}, "", false
		}
		legacy, gerr := d.vault.GetBox(accountID, hostHeader)
		if gerr != nil || legacy.KeyID != keyID {
			return boxRecord{}, "", false
		}
		return legacy, hostHeader, true
	}
	if box.KeyID != keyID || host == "" {
		return boxRecord{}, "", false
	}
	if hostHeader != "" && !strings.EqualFold(host, hostHeader) {
		return boxRecord{}, "", false
	}
	return box, host, true
}

func (d *Door) resolveCaller(w http.ResponseWriter, r *http.Request) (caller, bool) {
	key := r.Header.Get("X-API-Key")
	if key == "" {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return caller{}, false
	}
	if IsGateKey(key) {
		rec, err := d.vault.LookupGateKey(r.Context(), key)
		if err != nil {
			slog.Warn("gate refused gate key", "error", err)
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return caller{}, false
		}
		return caller{
			accountID: rec.AccountID,
			agentID:   rec.AgentID,
			gateKey:   true,
			networks:  rec.AllowedNetworks,
		}, true
	}
	rec, err := d.vault.LookupStandin(r.Context(), key)
	if err != nil {
		slog.Warn("gate unknown stand-in key")
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return caller{}, false
	}
	return caller{accountID: rec.AccountID, agentID: rec.AgentID, keyID: rec.RuleID}, true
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
		"X-Api-Key", "X-Gate-Host", "X-Gate-Path", "X-Gate-Service":
		return true
	}
	return false
}
