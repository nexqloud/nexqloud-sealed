package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequireControlToken(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler := requireControlToken(ok)

	t.Setenv("NEXQLOUD_CONTROL_TOKEN", "")
	rec := httptest.NewRecorder()
	handler(rec, httptest.NewRequest(http.MethodPut, "/v1/rules", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured token: status = %d, want 503", rec.Code)
	}

	t.Setenv("NEXQLOUD_CONTROL_TOKEN", "control-secret")
	for _, tc := range []struct {
		name   string
		header string
		want   int
	}{
		{"missing", "", http.StatusUnauthorized},
		{"wrong", "nope", http.StatusUnauthorized},
		{"right", "control-secret", http.StatusNoContent},
	} {
		req := httptest.NewRequest(http.MethodPut, "/v1/rules", nil)
		if tc.header != "" {
			req.Header.Set("X-Control-Token", tc.header)
		}
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s: status = %d, want %d", tc.name, rec.Code, tc.want)
		}
	}
}

func TestMergeMuxKeepsPublicAttestOpen(t *testing.T) {
	public := http.NewServeMux()
	public.HandleFunc("/attest", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	control := http.NewServeMux()
	control.HandleFunc("/v1/rules", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux := mergeMux(public, control)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/attest", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/attest status = %d, want 200", rec.Code)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/v1/rules", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("/v1/rules status = %d, want control handler", rec.Code)
	}
}
