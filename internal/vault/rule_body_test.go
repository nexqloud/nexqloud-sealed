package vault

import (
	"net/http"
	"testing"
)

func parseTestRules(t *testing.T, yaml string) RuleSet {
	t.Helper()
	rs, err := ParseRules([]byte(yaml))
	if err != nil {
		t.Fatalf("parse rules: %v", err)
	}
	return rs
}

const stripeRefundRules = `
rules:
  - service: "api.stripe.com"
    methods: [POST]
    path: /v1/refunds
    field: amount
    gt: 10000
    decision: hold
  - service: "api.stripe.com"
    decision: allow
`

func TestRefundAmountFormDataHeld(t *testing.T) {
	rs := parseTestRules(t, stripeRefundRules)
	call := Call{
		Service: "api.stripe.com",
		Method:  http.MethodPost,
		Path:    "/v1/refunds",
		Headers: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		Body:    []byte("amount=50000&charge=ch_123"),
	}
	if got := rs.Evaluate(call); got != DecisionHold {
		t.Fatalf("form refund $500: decision = %s, want hold", got)
	}
}

func TestRefundAmountFormDataSmallAllowed(t *testing.T) {
	rs := parseTestRules(t, stripeRefundRules)
	call := Call{
		Service: "api.stripe.com",
		Method:  http.MethodPost,
		Path:    "/v1/refunds",
		Headers: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		Body:    []byte("amount=50"),
	}
	if got := rs.Evaluate(call); got != DecisionAllow {
		t.Fatalf("form refund $0.50: decision = %s, want allow", got)
	}
}

func TestRefundMissingAmountHeld(t *testing.T) {
	rs := parseTestRules(t, stripeRefundRules)
	call := Call{
		Service: "api.stripe.com",
		Method:  http.MethodPost,
		Path:    "/v1/refunds",
		Headers: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		Body:    []byte("charge=ch_123"),
	}
	if got := rs.Evaluate(call); got != DecisionHold {
		t.Fatalf("full refund without amount: decision = %s, want hold", got)
	}
}

func TestRepeatedFormAmountHeld(t *testing.T) {
	rs := parseTestRules(t, stripeRefundRules)
	call := Call{
		Service: "api.stripe.com",
		Method:  http.MethodPost,
		Path:    "/v1/refunds",
		Headers: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		Body:    []byte("amount=1&amount=50000"),
	}
	if got := rs.Evaluate(call); got != DecisionHold {
		t.Fatalf("repeated form amount: decision = %s, want hold", got)
	}
}

func TestRepeatedJSONAmountHeld(t *testing.T) {
	rs := parseTestRules(t, stripeRefundRules)
	call := Call{
		Service: "api.stripe.com",
		Method:  http.MethodPost,
		Path:    "/v1/refunds",
		Headers: http.Header{"Content-Type": {"application/json"}},
		Body:    []byte(`{"amount":1,"amount":50000}`),
	}
	if got := rs.Evaluate(call); got != DecisionHold {
		t.Fatalf("duplicate JSON amount: decision = %s, want hold", got)
	}
}

func TestNestedDuplicateJSONHeld(t *testing.T) {
	rs := parseTestRules(t, stripeRefundRules)
	call := Call{
		Service: "api.stripe.com",
		Method:  http.MethodPost,
		Path:    "/v1/refunds",
		Headers: http.Header{"Content-Type": {"application/json"}},
		Body:    []byte(`{"nested":{"amount":1},"nested":{"amount":52}}`),
	}
	if got := rs.Evaluate(call); got != DecisionHold {
		t.Fatalf("duplicate nested JSON: decision = %s, want hold", got)
	}
}

func TestMultipartSingleAmountAllowedAndRepeatedHeld(t *testing.T) {
	rs := parseTestRules(t, stripeRefundRules)
	body := "--b\r\nContent-Disposition: form-data; name=\"amount\"\r\n\r\n50\r\n--b--\r\n"
	call := Call{
		Service: "api.stripe.com",
		Method:  http.MethodPost,
		Path:    "/v1/refunds",
		Headers: http.Header{"Content-Type": {`multipart/form-data; boundary=b`}},
		Body:    []byte(body),
	}
	if got := rs.Evaluate(call); got != DecisionAllow {
		t.Fatalf("single multipart amount: decision = %s, want allow", got)
	}
	dup := "--b\r\nContent-Disposition: form-data; name=\"amount\"\r\n\r\n50\r\n--b\r\nContent-Disposition: form-data; name=\"amount\"\r\n\r\n50000\r\n--b--\r\n"
	call.Body = []byte(dup)
	if got := rs.Evaluate(call); got != DecisionHold {
		t.Fatalf("repeated multipart amount: decision = %s, want hold", got)
	}
}

func TestRefundGarbageBodyHeld(t *testing.T) {
	rs := parseTestRules(t, stripeRefundRules)
	call := Call{
		Service: "api.stripe.com",
		Method:  http.MethodPost,
		Path:    "/v1/refunds",
		Headers: http.Header{"Content-Type": {"application/json"}},
		Body:    []byte("not json"),
	}
	if got := rs.Evaluate(call); got != DecisionHold {
		t.Fatalf("garbage body: decision = %s, want hold", got)
	}
}

func TestRefundJSONStillWorks(t *testing.T) {
	rs := parseTestRules(t, stripeRefundRules)
	for _, tc := range []struct {
		body string
		want Decision
	}{
		{`{"amount": 50000}`, DecisionHold},
		{`{"amount": 50}`, DecisionAllow},
	} {
		call := Call{
			Service: "api.stripe.com",
			Method:  http.MethodPost,
			Path:    "/v1/refunds",
			Headers: http.Header{"Content-Type": {"application/json"}},
			Body:    []byte(tc.body),
		}
		if got := rs.Evaluate(call); got != tc.want {
			t.Errorf("json %s: decision = %s, want %s", tc.body, got, tc.want)
		}
	}
}

func TestNestedJSONFieldAndMultipart(t *testing.T) {
	rs := parseTestRules(t, `
rules:
  - service: "api.example.com"
    field: amount.value
    gt: 100
    decision: hold
  - service: "api.example.com"
    decision: allow
`)
	call := Call{
		Service: "api.example.com",
		Method:  http.MethodPost,
		Headers: http.Header{"Content-Type": {"application/json"}},
		Body:    []byte(`{"amount":{"value":500}}`),
	}
	if got := rs.Evaluate(call); got != DecisionHold {
		t.Fatalf("nested json: decision = %s, want hold", got)
	}

	mpRules := parseTestRules(t, `
rules:
  - service: "api.example.com"
    field: amount
    gt: 100
    decision: hold
  - service: "api.example.com"
    decision: allow
`)
	body := "--b\r\nContent-Disposition: form-data; name=\"amount\"\r\n\r\n500\r\n--b--\r\n"
	call = Call{
		Service: "api.example.com",
		Method:  http.MethodPost,
		Headers: http.Header{"Content-Type": {"multipart/form-data; boundary=b"}},
		Body:    []byte(body),
	}
	if got := mpRules.Evaluate(call); got != DecisionHold {
		t.Fatalf("multipart: decision = %s, want hold", got)
	}
}

func TestAllowRuleWithUnreadableFieldDoesNotMatch(t *testing.T) {
	rs := parseTestRules(t, `
rules:
  - service: "api.example.com"
    field: amount
    gt: 100
    decision: hold
  - service: "api.example.com"
    decision: allow
`)
	call := Call{
		Service: "api.example.com",
		Method:  http.MethodPost,
		Headers: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		Body:    []byte("amount=50000"),
	}
	if got := rs.Evaluate(call); got != DecisionHold {
		t.Fatalf("gated form: decision = %s, want hold", got)
	}
}

func TestRulePathIsCanonicalized(t *testing.T) {
	rs := parseTestRules(t, `
rules:
  - service: "api.example.com"
    path: /v1/refunds
    decision: deny
`)
	call := Call{Service: "api.example.com", Method: http.MethodPost, Path: "/v1/refunds"}
	if got := rs.Evaluate(call); got != DecisionDeny {
		t.Fatalf("decision = %s, want deny", got)
	}
}
