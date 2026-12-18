package vault

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

// doorCall is one admitted request with the key already resolved. host is the
// legacy sealed host hint (empty for public calls: the host comes from the
// sealed key). public also asks for the SealedBox-Decision response header.
type doorCall struct {
	ctx        context.Context
	caller     caller
	service    string
	method     string
	path       string
	headers    http.Header
	body       io.Reader
	remoteAddr string
	host       string
	public     bool
}

// ServeHTTP handles one gated call on the header door. Every HTTP method is
// forwarded verbatim; the key travels in X-API-Key, the service name in
// X-Gate-Service (or the legacy host in X-Gate-Host), and the path in
// X-Gate-Path.
func (d *Door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if d.vault.Frozen() {
		http.Error(w, `{"error":"gate is handing over"}`, http.StatusServiceUnavailable)
		return
	}
	key := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if key == "" {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	c, ok := d.resolveKey(w, r.Context(), key)
	if !ok {
		return
	}
	name := strings.TrimSpace(r.Header.Get("X-Gate-Service"))
	rawPath := r.Header.Get("X-Gate-Path")
	if rawPath == "" {
		rawPath = "/"
	}
	d.admit(w, doorCall{
		ctx:        r.Context(),
		caller:     c,
		service:    name,
		method:     r.Method,
		path:       rawPath,
		headers:    r.Header,
		body:       r.Body,
		remoteAddr: r.RemoteAddr,
		host:       r.Header.Get("X-Gate-Host"),
	})
}

// ServePublic handles one call from the public door: the key was read from the
// provider's usual header, and the target host comes only from the sealed key.
func (d *Door) ServePublic(w http.ResponseWriter, r *http.Request, service, path string) {
	if d.vault.Frozen() {
		http.Error(w, `{"error":"gate is handing over"}`, http.StatusServiceUnavailable)
		return
	}
	key, ok := publicRequestKey(r.Header)
	if !ok {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	c, ok := d.resolveKey(w, r.Context(), key)
	if !ok {
		return
	}
	headers := r.Header.Clone()
	headers.Del("Authorization")
	headers.Del("X-Api-Key")
	headers.Del("X-Gate-Host")
	headers.Del("X-Gate-Path")
	headers.Del("X-Gate-Service")
	d.admit(w, doorCall{
		ctx:        r.Context(),
		caller:     c,
		service:    service,
		method:     r.Method,
		path:       path,
		headers:    headers,
		body:       r.Body,
		remoteAddr: r.RemoteAddr,
		public:     true,
	})
}

// admit does everything after the caller is known: block and network checks,
// name to key id, box lookup, rules, approvals, swap and receipts.
func (d *Door) admit(w http.ResponseWriter, c doorCall) {
	ctx := c.ctx
	accountID := c.caller.accountID
	name := c.service
	hostHeader := c.host
	label := name
	if label == "" {
		label = hostHeader
	}
	markDecision := func(decision Decision) {
		if c.public {
			w.Header().Set("SealedBox-Decision", string(decision))
		}
	}
	sealedHost := ""
	deny := func(service string, path string, status int, ruleSetHash, approvalID string) {
		markDecision(DecisionDeny)
		raw := d.decisionReceipt(w, c.caller.accountID, c.caller.keyID, c.caller.agentID, service, c.method, path, status, DecisionDeny, ruleSetHash, approvalID)
		writeDecisionApproval(w, status, DecisionDeny, "", sealedHost)
		d.vault.PushReceipt(ctx, ReceiptPing{
			AccountID: accountID,
			AgentID:   c.caller.agentID,
			Service:   service,
			Method:    c.method,
			Path:      path,
			Decision:  string(DecisionDeny),
			Status:    status,
			Receipt:   raw,
		})
	}

	path, err := CanonicalPath(c.path)
	if err != nil {
		deny(label, c.path, http.StatusBadRequest, "", "")
		return
	}

	if c.caller.agentID != "" && d.vault.AgentBlocked(ctx, accountID, c.caller.agentID) {
		deny(label, path, http.StatusForbidden, "", "")
		return
	}

	if c.caller.gateKey {
		if !callerAllowed(c.caller.networks, c.remoteAddr) {
			deny(name, path, http.StatusForbidden, "", "")
			return
		}
		if name == "" {
			deny("", path, http.StatusForbidden, "", "")
			return
		}
		keyID, err := d.vault.ServiceKeyID(ctx, accountID, name)
		if err != nil {
			deny(name, path, http.StatusForbidden, "", "")
			return
		}
		c.caller.keyID = keyID
	}

	box, host, found := d.resolveBox(accountID, c.caller.keyID, hostHeader)
	if !found {
		deny(label, path, http.StatusForbidden, "", "")
		return
	}
	if c.caller.gateKey {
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
	sealedHost = host

	if c.body == nil {
		c.body = http.NoBody
	}
	body, err := io.ReadAll(io.LimitReader(c.body, maxGateBodyBytes+1))
	if err != nil {
		http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
		return
	}
	if len(body) > maxGateBodyBytes {
		http.Error(w, `{"error":"request body too large"}`, http.StatusRequestEntityTooLarge)
		return
	}

	ruleYAML, err := d.vault.GetRule(ctx, c.caller.keyID)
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
		Method:    c.method,
		Path:      path,
		Headers:   forwardHeaders(c.headers),
		Body:      body,
	}

	decision := ruleSet.Evaluate(call)
	var approvalID string
	if decision == DecisionHold {
		outcome, ap, err := d.vault.ResolveHold(ctx, accountID, c.caller.keyID, service, call.Method, path, body, c.caller.agentID)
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
		result, err := d.vault.SwapByKeyID(ctx, accountID, c.caller.keyID, call.Method, service, path, firstHeaders(call.Headers), body, ruleSetHash, c.caller.agentID)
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
		markDecision(DecisionAllow)
		writeSwapResult(w, result)
	case DecisionHold:
		status = http.StatusPreconditionRequired
		markDecision(DecisionHold)
		rawReceipt = d.decisionReceipt(w, accountID, c.caller.keyID, c.caller.agentID, service, c.method, path, status, DecisionHold, ruleSetHash, approvalID)
		writeDecisionApproval(w, status, DecisionHold, approvalID, sealedHost)
	case DecisionLimit:
		status = http.StatusTooManyRequests
		markDecision(DecisionLimit)
		rawReceipt = d.decisionReceipt(w, accountID, c.caller.keyID, c.caller.agentID, service, c.method, path, status, DecisionLimit, ruleSetHash, approvalID)
		writeDecisionApproval(w, status, DecisionLimit, approvalID, sealedHost)
	case DecisionStopped:
		status = http.StatusLocked
		markDecision(DecisionStopped)
		rawReceipt = d.decisionReceipt(w, accountID, c.caller.keyID, c.caller.agentID, service, c.method, path, status, DecisionStopped, ruleSetHash, approvalID)
		writeDecisionApproval(w, status, DecisionStopped, approvalID, sealedHost)
	default:
		status = http.StatusForbidden
		markDecision(DecisionDeny)
		rawReceipt = d.decisionReceipt(w, accountID, c.caller.keyID, c.caller.agentID, service, c.method, path, status, DecisionDeny, ruleSetHash, approvalID)
		writeDecisionApproval(w, status, DecisionDeny, approvalID, sealedHost)
	}
	d.vault.PushReceipt(ctx, ReceiptPing{
		AccountID:   accountID,
		AgentID:     c.caller.agentID,
		Service:     service,
		Method:      c.method,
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

func (d *Door) resolveKey(w http.ResponseWriter, ctx context.Context, key string) (caller, bool) {
	if IsGateKey(key) {
		rec, err := d.vault.LookupGateKey(ctx, key)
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
	rec, err := d.vault.LookupStandin(ctx, key)
	if err != nil {
		slog.Warn("gate unknown stand-in key")
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return caller{}, false
	}
	return caller{accountID: rec.AccountID, agentID: rec.AgentID, keyID: rec.RuleID}, true
}

// publicRequestKey reads the gate or stand-in key from Authorization (Bearer
// or Basic, username or password) or X-Api-Key. A call carrying two different
// keys is refused.
func publicRequestKey(h http.Header) (string, bool) {
	var keys []string
	add := func(k string) {
		k = strings.TrimSpace(k)
		if k == "" {
			return
		}
		for _, seen := range keys {
			if seen == k {
				return
			}
		}
		keys = append(keys, k)
	}
	add(h.Get("X-Api-Key"))
	if auth := strings.TrimSpace(h.Get("Authorization")); auth != "" {
		if scheme, rest, ok := strings.Cut(auth, " "); ok {
			switch strings.ToLower(scheme) {
			case "bearer":
				add(rest)
			case "basic":
				if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest)); err == nil {
					user, pass, _ := strings.Cut(string(raw), ":")
					add(user)
					add(pass)
				}
			}
		}
	}
	if len(keys) != 1 {
		return "", false
	}
	return keys[0], true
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

type refusalStyle struct {
	outerType string
	errorType string
}

var refusalStyles = map[string]refusalStyle{
	"api.stripe.com": {errorType: "invalid_request_error"},
}

type refusalError struct {
	Type       string `json:"type"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	Decision   string `json:"decision"`
	ApprovalID string `json:"approval_id,omitempty"`
}

func refusalMessage(d Decision, approvalID string) string {
	switch d {
	case DecisionHold:
		return fmt.Sprintf("Held for approval in SealedBox (approval %s). Send the same request again after it is approved.", approvalID)
	case DecisionDeny:
		return "Refused by a SealedBox rule."
	case DecisionLimit:
		return "Limited by a SealedBox rule."
	case DecisionStopped:
		return "Stopped by SealedBox."
	}
	return "Refused by a SealedBox rule."
}

func writeDecisionApproval(w http.ResponseWriter, code int, d Decision, approvalID, host string) {
	decision := string(d)
	style := refusalStyle{outerType: "error", errorType: "sealedbox_" + decision}
	if override, ok := refusalStyles[strings.ToLower(host)]; ok {
		style = override
		if style.errorType == "" {
			style.errorType = "sealedbox_" + decision
		}
	}
	errObj := refusalError{
		Type:     style.errorType,
		Code:     "sealedbox_" + decision,
		Message:  refusalMessage(d, approvalID),
		Decision: decision,
	}
	if d == DecisionHold {
		errObj.ApprovalID = approvalID
		if approvalID != "" {
			w.Header().Set("SealedBox-Approval", approvalID)
		}
	}
	body := map[string]any{"error": errObj}
	if style.outerType != "" {
		body["type"] = style.outerType
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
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
