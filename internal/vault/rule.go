package vault

import (
	"fmt"
	"net/http"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Decision is the gate's verdict for one call. It is the platform's vocabulary,
// mapped from the POC's allow/ask/refuse: ask -> hold, refuse -> deny. limit and
// stopped are valid but not produced by the POC rule engine (fail-closed deny).
type Decision string

const (
	DecisionAllow   Decision = "allow"
	DecisionHold    Decision = "hold"
	DecisionDeny    Decision = "deny"
	DecisionLimit   Decision = "limit"
	DecisionStopped Decision = "stopped"
)

func (d Decision) valid() bool {
	switch d {
	case DecisionAllow, DecisionHold, DecisionDeny, DecisionLimit, DecisionStopped:
		return true
	}
	return false
}

// Call is one gated outbound request: the target and the request to forward once
// the vault has swapped in the real key. Service is the target host only (no
// scheme); the vault always dials it over TLS.
type Call struct {
	AccountID string
	Service   string
	Method    string
	Path      string
	Headers   http.Header
	Body      []byte
}

// Rule is one customer policy line. First match wins; an empty set denies.
type Rule struct {
	Service  string   `yaml:"service,omitempty"`
	Methods  []string `yaml:"methods,omitempty"`
	Path     string   `yaml:"path,omitempty"`
	Field    string   `yaml:"field,omitempty"`
	GT       *float64 `yaml:"gt,omitempty"`
	Decision Decision `yaml:"decision"`
}

// RuleSet is the active rule set for one account, stored as a sealed blob.
type RuleSet struct {
	Rules []Rule `yaml:"rules"`
}

func ParseRules(data []byte) (RuleSet, error) {
	var rs RuleSet
	if err := yaml.Unmarshal(data, &rs); err != nil {
		return RuleSet{}, err
	}
	for i, r := range rs.Rules {
		if !r.Decision.valid() {
			return RuleSet{}, fmt.Errorf("rule %d: unknown decision %q", i, r.Decision)
		}
		if r.Path != "" {
			canonical, err := CanonicalPath(r.Path)
			if err != nil {
				return RuleSet{}, fmt.Errorf("rule %d: invalid path: %w", i, err)
			}
			rs.Rules[i].Path = canonical
		}
	}
	return rs, nil
}

// Evaluate returns the decision of the first matching rule, in order; an empty
// rule set denies (fail closed).
func (rs RuleSet) Evaluate(call Call) Decision {
	for _, r := range rs.Rules {
		if r.matches(call) {
			return r.Decision
		}
	}
	return DecisionDeny
}

func (r Rule) matches(call Call) bool {
	if r.Service != "" && r.Service != "*" && r.Service != call.Service {
		return false
	}
	if len(r.Methods) > 0 && !containsString(r.Methods, call.Method) {
		return false
	}
	if r.Path != "" && !strings.HasPrefix(call.Path, r.Path) {
		return false
	}
	if r.Field != "" {
		value, ok := bodyField(call.Body, call.Headers, r.Field)
		if !ok || r.GT == nil {
			// The field cannot be read: a restrictive rule applies (fail
			// closed toward its decision), an allow rule does not match.
			return r.Decision != DecisionAllow
		}
		if value <= *r.GT {
			return false
		}
	}
	return true
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

