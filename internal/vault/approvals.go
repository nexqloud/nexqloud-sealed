package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Approval is one held call: the exact request bound to a fingerprint, waiting
// for a person to approve or refuse it. Approvals live in the gate's store so a
// decision survives a restart; the approve is single-use and bound to the same
// request fingerprint (account + host + method + path + body).
type Approval struct {
	ID          string     `json:"id"`
	AccountID   string     `json:"account_id"`
	AgentID     string     `json:"agent_id,omitempty"`
	RuleID      string     `json:"rule_id"`
	Service     string     `json:"service"`
	Method      string     `json:"method"`
	Path        string     `json:"path"`
	RequestHash string     `json:"request_hash"`
	State       string     `json:"state"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
	DecidedBy   string     `json:"decided_by,omitempty"`
	ConsumedAt  *time.Time `json:"consumed_at,omitempty"`
}

const (
	ApprovalWaiting  = "waiting"
	ApprovalApproved = "approved"
	ApprovalRefused  = "refused"
	ApprovalExpired  = "expired"

	approvalTTL       = 15 * time.Minute
	maxApprovalsShown = 200
)

var (
	ErrApprovalNotFound = errors.New("vault: approval not found")
	ErrApprovalDecided  = errors.New("vault: approval already decided")
	ErrApprovalExpired  = errors.New("vault: approval expired")
)

func approvalStoreKey(id string) string       { return "approval:" + id }
func approvalsIndexKey(account string) string { return "approvals:" + account }

// RequestFingerprint binds an approval to the exact request: same account,
// target host, method, path and body. A retry of anything else is a new hold.
func RequestFingerprint(accountID, service, method, path string, body []byte) string {
	b := sha256.Sum256(body)
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s", accountID, service, method, path, hex.EncodeToString(b[:]))
	return hex.EncodeToString(h.Sum(nil))
}

func (v *Vault) loadApprovalIDs(ctx context.Context, account string) ([]string, error) {
	raw, err := v.store.Get(ctx, approvalsIndexKey(account))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		return nil, errors.New("vault: approvals index is corrupt")
	}
	return ids, nil
}

func (v *Vault) saveApprovalIDs(ctx context.Context, account string, ids []string) error {
	if len(ids) > maxApprovalsShown {
		ids = ids[len(ids)-maxApprovalsShown:]
	}
	b, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	return v.store.Put(ctx, approvalsIndexKey(account), b)
}

func (v *Vault) loadApproval(ctx context.Context, account, id string) (Approval, error) {
	raw, err := v.store.Get(ctx, approvalStoreKey(account+"\x00"+id))
	if err != nil {
		return Approval{}, ErrApprovalNotFound
	}
	var ap Approval
	if err := json.Unmarshal(raw, &ap); err != nil {
		return Approval{}, err
	}
	return ap, nil
}

func (v *Vault) saveApproval(ctx context.Context, ap Approval) error {
	b, err := json.Marshal(ap)
	if err != nil {
		return err
	}
	return v.store.Put(ctx, approvalStoreKey(ap.AccountID+"\x00"+ap.ID), b)
}

// ResolveHold handles a rule that says hold: it returns "waiting" (with the
// approval the caller should be told about), "approved" (a prior approval for
// the exact request is consumed now, and the call proceeds as allow), or
// "denied" (a prior refusal for the exact request still stands). A new
// approval is created when no live one matches.
func (v *Vault) ResolveHold(ctx context.Context, accountID, ruleID, service, method, path string, body []byte, agentID ...string) (string, Approval, error) {
	agent := ""
	if len(agentID) > 0 {
		agent = agentID[0]
	}
	fp := RequestFingerprint(accountID, service, method, path, body)
	now := time.Now().UTC()

	v.approvalMu.Lock()
	defer v.approvalMu.Unlock()

	ids, err := v.loadApprovalIDs(ctx, accountID)
	if err != nil {
		return "", Approval{}, err
	}
	for i := len(ids) - 1; i >= 0; i-- {
		ap, err := v.loadApproval(ctx, accountID, ids[i])
		if err != nil || ap.RequestHash != fp {
			continue
		}
		switch ap.State {
		case ApprovalWaiting:
			if now.Before(ap.ExpiresAt) {
				return ApprovalWaiting, ap, nil
			}
			ap.State = ApprovalExpired
			_ = v.saveApproval(ctx, ap)
		case ApprovalApproved:
			if ap.ConsumedAt == nil && now.Before(ap.ExpiresAt) {
				ap.ConsumedAt = &now
				if err := v.saveApproval(ctx, ap); err != nil {
					return "", Approval{}, err
				}
				return ApprovalApproved, ap, nil
			}
		case ApprovalRefused:
			if now.Before(ap.ExpiresAt) {
				return "denied", ap, nil
			}
		}
	}

	idBytes, err := newID("apr_")
	if err != nil {
		return "", Approval{}, err
	}
	ap := Approval{
		ID:          idBytes,
		AccountID:   accountID,
		AgentID:     agent,
		RuleID:      ruleID,
		Service:     service,
		Method:      method,
		Path:        path,
		RequestHash: fp,
		State:       ApprovalWaiting,
		CreatedAt:   now,
		ExpiresAt:   now.Add(approvalTTL),
	}
	apRaw, err := json.Marshal(ap)
	if err != nil {
		return "", Approval{}, err
	}
	ids = append(ids, ap.ID)
	if len(ids) > maxApprovalsShown {
		ids = ids[len(ids)-maxApprovalsShown:]
	}
	idxRaw, err := json.Marshal(ids)
	if err != nil {
		return "", Approval{}, err
	}
	if err := v.store.PutBatch(ctx, []Entry{
		{Key: approvalStoreKey(ap.AccountID + "\x00" + ap.ID), Value: apRaw},
		{Key: approvalsIndexKey(accountID), Value: idxRaw},
	}); err != nil {
		return "", Approval{}, err
	}
	return ApprovalWaiting, ap, nil
}

// ListApprovals returns an account's approvals, newest first. A waiting one
// past its expiry is reported (and saved) as expired.
func (v *Vault) ListApprovals(ctx context.Context, accountID string) ([]Approval, error) {
	v.approvalMu.Lock()
	defer v.approvalMu.Unlock()

	ids, err := v.loadApprovalIDs(ctx, accountID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	out := make([]Approval, 0, len(ids))
	for i := len(ids) - 1; i >= 0; i-- {
		ap, err := v.loadApproval(ctx, accountID, ids[i])
		if err != nil {
			continue
		}
		if ap.State == ApprovalWaiting && !now.Before(ap.ExpiresAt) {
			ap.State = ApprovalExpired
			_ = v.saveApproval(ctx, ap)
		}
		out = append(out, ap)
	}
	return out, nil
}

// DecideApproval records a person's approve/refuse for a waiting approval.
func (v *Vault) DecideApproval(ctx context.Context, accountID, id, decision, decidedBy string) (Approval, error) {
	if decision != "approve" && decision != "refuse" {
		return Approval{}, errors.New("decision must be approve or refuse")
	}
	v.approvalMu.Lock()
	defer v.approvalMu.Unlock()

	ids, ierr := v.loadApprovalIDs(ctx, accountID)
	if ierr != nil {
		return Approval{}, ierr
	}
	found := false
	for _, aid := range ids {
		if aid == id {
			found = true
			break
		}
	}
	if !found {
		return Approval{}, ErrApprovalNotFound
	}
	ap, err := v.loadApproval(ctx, accountID, id)
	if err != nil {
		return Approval{}, err
	}
	if ap.State != ApprovalWaiting {
		return Approval{}, ErrApprovalDecided
	}
	now := time.Now().UTC()
	if !now.Before(ap.ExpiresAt) {
		ap.State = ApprovalExpired
		_ = v.saveApproval(ctx, ap)
		return Approval{}, ErrApprovalExpired
	}
	ap.State = ApprovalApproved
	if decision == "refuse" {
		ap.State = ApprovalRefused
	}
	ap.DecidedAt = &now
	ap.DecidedBy = decidedBy
	if err := v.saveApproval(ctx, ap); err != nil {
		return Approval{}, err
	}
	return ap, nil
}
