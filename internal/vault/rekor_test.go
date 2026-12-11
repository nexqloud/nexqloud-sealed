package vault

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestSwapReceiptPublishedToRekor(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")

	rekor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Location", "/api/v1/log/entries/uuid-abc")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"uuid-abc": map[string]any{"logIndex": 42, "integratedTime": 1700000000, "logID": "logid"},
		})
	}))
	defer rekor.Close()
	t.Setenv("REKOR_SERVER", rekor.URL)

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"auth": r.Header.Get("Authorization")})
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	host := u.Host

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	v.httpClient = upstream.Client()

	pub, err := ParseSealPublicKey(v.SealPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	env, err := WrapKey(pub, []byte("sk_test_secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.SealKey("acct1", "stripe", env); err != nil {
		t.Fatal(err)
	}

	result, err := v.Swap(context.Background(), "acct1", "stripe", http.MethodPost, host, "/v1/refunds", nil, []byte(`{"amount":40}`), "")
	if err != nil {
		t.Fatalf("swap: %v", err)
	}

	if result.Receipt.LogIndex != "42" {
		t.Fatalf("log_index = %q, want 42", result.Receipt.LogIndex)
	}
	if result.Receipt.Package["schema"] != "sealed-gate-swap/1" {
		t.Fatalf("schema = %v", result.Receipt.Package["schema"])
	}
}
