package vault

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"nexqloud-sealed/internal/enclave"
)

func TestEnvelopeBindsAccountHostsAndAuth(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	priv, err := NewSealKey()
	if err != nil {
		t.Fatal(err)
	}
	env, err := WrapSealedKey(priv.PublicKey(), SealedKeyPayload{
		AccountID: "acct1",
		Hosts:     []string{"api.stripe.com"},
		Auth:      AuthSpec{Kind: "header", Name: "X-Api-Key"},
		Key:       "sk_live_x",
	})
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	payload, err := UnwrapKeyPayload(priv, env)
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	if payload.AccountID != "acct1" || len(payload.Hosts) != 1 || payload.Hosts[0] != "api.stripe.com" || payload.Auth.Kind != "header" || payload.Auth.Name != "X-Api-Key" || payload.Key != "sk_live_x" {
		t.Fatalf("unexpected payload: %+v", payload)
	}
}

func TestOldEnvelopeSchemaRejected(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	priv, _ := NewSealKey()
	old := `{"schema":"sealed-vault-key/1","ephemeral_public_key":"","salt":"","nonce":"","ciphertext":""}`
	if _, err := UnwrapKeyPayload(priv, []byte(old)); err == nil {
		t.Fatal("old envelope schema must be rejected")
	}
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.SealKey("acct1", "api.stripe.com", []byte(old)); err == nil {
		t.Fatal("sealing an old-format envelope must be refused")
	}
}

func TestSealRefusesWrongAccountAndHost(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ParseSealPublicKey(v.SealPublicKey())
	env, err := WrapSealedKey(pub, SealedKeyPayload{
		AccountID: "acct1",
		Hosts:     []string{"api.stripe.com"},
		Auth:      AuthSpec{Kind: "bearer"},
		Key:       "sk_live_x",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.SealKey("acct2", "api.stripe.com", env); err == nil {
		t.Fatal("filing acct1's envelope under acct2 must be refused")
	}
	if _, err := v.SealKey("acct1", "evil.example.com", env); err == nil {
		t.Fatal("filing the envelope under a host not in hosts must be refused")
	}
}

func TestAuthShapesInjected(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")

	for _, tc := range []struct {
		name string
		auth AuthSpec
		want func(r *http.Request) bool
	}{
		{"bearer", AuthSpec{Kind: "bearer"}, func(r *http.Request) bool {
			return r.Header.Get("Authorization") == "Bearer sk_live_real"
		}},
		{"header", AuthSpec{Kind: "header", Name: "X-Api-Key"}, func(r *http.Request) bool {
			return r.Header.Get("X-Api-Key") == "sk_live_real" && r.Header.Get("Authorization") == ""
		}},
		{"query", AuthSpec{Kind: "query", Name: "key"}, func(r *http.Request) bool {
			return r.URL.Query().Get("key") == "sk_live_real" && r.Header.Get("Authorization") == ""
		}},
		{"basic", AuthSpec{Kind: "basic", Username: "user"}, func(r *http.Request) bool {
			u, p, ok := r.BasicAuth()
			return ok && u == "user" && p == "sk_live_real"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotReq *http.Request
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotReq = r
				w.WriteHeader(http.StatusOK)
			}))
			defer upstream.Close()

			u, _ := url.Parse(upstream.URL)
			host := u.Host

			v, err := New()
			if err != nil {
				t.Fatal(err)
			}
			v.httpClient = upstream.Client()
			pub, _ := ParseSealPublicKey(v.SealPublicKey())
			env, err := WrapSealedKey(pub, SealedKeyPayload{
				AccountID: "acct1",
				Hosts:     []string{host},
				Auth:      tc.auth,
				Key:       "sk_live_real",
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.SealKey("acct1", host, env); err != nil {
				t.Fatal(err)
			}
			if _, err := v.Swap(context.Background(), "acct1", host, http.MethodGet, host, "/v1/x", nil, nil, "h"); err != nil {
				t.Fatalf("swap: %v", err)
			}
			if gotReq == nil {
				t.Fatal("upstream not called")
			}
			if !tc.want(gotReq) {
				t.Fatalf("auth shape not injected correctly: headers=%v query=%v", gotReq.Header, gotReq.URL.Query())
			}
		})
	}
}

func TestSwapRefusesHostOutsideEnvelope(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream must not be called for a host outside the envelope")
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	host := u.Host

	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ParseSealPublicKey(v.SealPublicKey())
	env, err := WrapSealedKey(pub, SealedKeyPayload{
		AccountID: "acct1",
		Hosts:     []string{host},
		Auth:      AuthSpec{Kind: "bearer"},
		Key:       "sk_live_real",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.SealKey("acct1", host, env); err != nil {
		t.Fatal(err)
	}
	// Swap addressing a different target host with the same stored box.
	otherEnv, _ := WrapSealedKey(pub, SealedKeyPayload{
		AccountID: "acct1", Hosts: []string{"api.stripe.com"}, Auth: AuthSpec{Kind: "bearer"}, Key: "k",
	})
	if _, err := v.SealKey("acct1", "api.stripe.com", otherEnv); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Swap(context.Background(), "acct1", "api.stripe.com", http.MethodGet, "evil.example.com", "/x", nil, nil, "h"); err == nil {
		t.Fatal("swap to a host outside the envelope must be refused")
	}
}

func TestAttestReportDataV2BindsBothKeysAndNonce(t *testing.T) {
	sign := []byte("signing-pubkey-bytes")
	seal := []byte("seal-pubkey-bytes")
	nonce := []byte("01234567890123456789012345678901")

	want := sha512.Sum512(append(append(append([]byte("sealedbox-attest/2"), sign...), seal...), nonce...))
	got := enclave.AttestReportDataV2(sign, seal, nonce)
	if got != want {
		t.Fatal("report_data does not match sha512(domain || signing || seal || nonce)")
	}
	got2 := enclave.AttestReportDataV2(sign, []byte("other-seal"), nonce)
	if got2 == got {
		t.Fatal("changing the seal key must change report_data")
	}
	got3 := enclave.AttestReportDataV2(sign, seal, []byte("other-nonce"))
	if got3 == got {
		t.Fatal("changing the nonce must change report_data")
	}
}

func TestSealKeySchemaBases(t *testing.T) {
	priv, _ := NewSealKey()
	env, err := WrapKey(priv.PublicKey(), []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	var parsed Envelope
	if err := json.Unmarshal(env, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Schema != "sealed-vault-key/2" {
		t.Fatalf("schema = %q", parsed.Schema)
	}
	if _, err := base64.StdEncoding.DecodeString(parsed.Cipher); err != nil {
		t.Fatal(err)
	}
}
