package vault

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

type BlockedAgent struct {
	AccountID string `json:"account_id"`
	AgentID   string `json:"agent_id"`
}

type ChipSecretFlags struct {
	GateCAKey  bool `json:"gate_ca_key"`
	GateCACert bool `json:"gate_ca_cert"`
	TLSKey     bool `json:"tls_key"`
	TLSCert    bool `json:"tls_cert"`
	TLSCSR     bool `json:"tls_csr"`
}

// StateStatus lists the ids the vault holds, never secret values or rule text,
// so the control plane can repair only what is missing.
type StateStatus struct {
	BootID              string          `json:"boot_id"`
	KeyIDs              []string        `json:"key_ids"`
	StandinFingerprints []string        `json:"standin_fingerprints"`
	Blocked             []BlockedAgent  `json:"blocked"`
	GateKeyHashes       []string        `json:"gate_key_hashes"`
	ChipSecrets         ChipSecretFlags `json:"chip_secrets"`
	RuleVersions        map[string]int  `json:"rule_versions"`
	PausedKeyIDs        []string        `json:"paused_key_ids"`
}

func (v *Vault) BootID() string { return v.bootID }

func (v *Vault) Status() (StateStatus, error) {
	lister, ok := v.store.(interface{ ListKeys() []string })
	if !ok {
		return StateStatus{}, errors.New("vault: state status needs the state manifest")
	}
	out := StateStatus{
		BootID:              v.bootID,
		KeyIDs:              []string{},
		StandinFingerprints: []string{},
		Blocked:             []BlockedAgent{},
		GateKeyHashes:       []string{},
		RuleVersions:        map[string]int{},
		PausedKeyIDs:        []string{},
	}
	keys := lister.ListKeys()
	sort.Strings(keys)
	for _, key := range keys {
		switch {
		case strings.HasPrefix(key, "boxid:"):
			_, rest, ok := strings.Cut(strings.TrimPrefix(key, "boxid:"), "\x00")
			if ok && rest != "" {
				out.KeyIDs = append(out.KeyIDs, rest)
			}
		case strings.HasPrefix(key, "standin:"):
			if fp := strings.TrimPrefix(key, "standin:"); fp != "" {
				out.StandinFingerprints = append(out.StandinFingerprints, fp)
			}
		case strings.HasPrefix(key, "gatekey:"):
			if h := strings.TrimPrefix(key, "gatekey:"); h != "" {
				out.GateKeyHashes = append(out.GateKeyHashes, h)
			}
		case strings.HasPrefix(key, "rulever:"):
			id := strings.TrimPrefix(key, "rulever:")
			raw, err := v.store.Get(context.Background(), key)
			if err != nil {
				continue
			}
			var rec ruleVersionRecord
			if json.Unmarshal(raw, &rec) != nil {
				continue
			}
			out.RuleVersions[id] = rec.Version
		case strings.HasPrefix(key, "pausemarker:"):
			id := strings.TrimPrefix(key, "pausemarker:")
			raw, err := v.store.Get(context.Background(), key)
			if err != nil {
				if !errors.Is(err, ErrNotFound) && id != "" {
					out.PausedKeyIDs = append(out.PausedKeyIDs, id)
				}
				continue
			}
			if string(raw) != "0" && id != "" {
				out.PausedKeyIDs = append(out.PausedKeyIDs, id)
			}
		case strings.HasPrefix(key, "blocked:"):
			acct, agent, ok := strings.Cut(strings.TrimPrefix(key, "blocked:"), "\x00")
			if !ok || acct == "" || agent == "" {
				continue
			}
			raw, err := v.store.Get(context.Background(), key)
			if err != nil {
				if !errors.Is(err, ErrNotFound) {
					out.Blocked = append(out.Blocked, BlockedAgent{AccountID: acct, AgentID: agent})
				}
				continue
			}
			if string(raw) != "0" {
				out.Blocked = append(out.Blocked, BlockedAgent{AccountID: acct, AgentID: agent})
			}
		}
	}
	has := func(name string) bool {
		for _, k := range keys {
			if k == name {
				return true
			}
		}
		return false
	}
	out.ChipSecrets = ChipSecretFlags{
		GateCAKey:  has(gateSecretCAKey),
		GateCACert: has(gateSecretCACert),
		TLSKey:     has(gateSecretTLSKey),
		TLSCert:    has(gateSecretTLSCert),
		TLSCSR:     has(gateSecretTLSCSR),
	}
	return out, nil
}
