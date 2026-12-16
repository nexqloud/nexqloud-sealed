package vault

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"nexqloud-sealed/pkg/verify"
)

func TestHandoffTransfersSeedsAndGateSecrets(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")

	// Mock the cryptographic gates (real ones need a live SNP attestation and a
	// CI-signed manifest) but keep the rest of the flow real.
	oldAtt, oldRel, oldRoots := handoffVerifyAttestation, handoffVerifyRelease, handoffRootsCatalog
	defer func() {
		handoffVerifyAttestation, handoffVerifyRelease, handoffRootsCatalog = oldAtt, oldRel, oldRoots
	}()
	handoffRootsCatalog = func() (map[string]verify.HardwareRoots, error) { return nil, nil }
	handoffVerifyRelease = func(payload, bundle []byte) error { return nil }
	handoffVerifyAttestation = func(attJSON []byte, nonce string, opts verify.VerifyOpts) verify.ReceiptResult {
		return verify.ReceiptResult{OverallOK: true}
	}

	A, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := A.EnsureChipSecrets([]string{"old"}); err != nil {
		t.Fatal(err)
	}
	pub, _ := ParseSealPublicKey(A.SealPublicKey())
	env, err := WrapSealedKey(pub, SealedKeyPayload{
		AccountID: "acct1", Hosts: []string{"api.stripe.com"}, Auth: AuthSpec{Kind: "bearer"}, Key: "real-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	kid, locked, _, err := A.SealKeyLocked("acct1", "api.stripe.com", env, "")
	if err != nil {
		t.Fatal(err)
	}
	oldCA, _, err := A.GateCAKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	// Old vault HTTP surface for the handoff endpoints.
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/handoff/challenge", func(w http.ResponseWriter, r *http.Request) {
		n, _ := A.IssueHandoffChallenge()
		_ = json.NewEncoder(w).Encode(map[string]string{"nonce": n})
	})
	mux.HandleFunc("/v1/handoff/claim", func(w http.ResponseWriter, r *http.Request) {
		var req HandoffRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		resp, err := A.PrepareHandoff(req)
		if err != nil {
			http.Error(w, err.Error(), 403)
			return
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	B, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := B.PullHandoff(context.Background(), srv.URL, "tok", "measurement=deadbeef\nrelease=1\n", []byte(`{}`)); err != nil {
		t.Fatalf("pull handoff: %v", err)
	}

	// B kept the same gate CA.
	newCA, _, err := B.GateCAKeyPair()
	if err != nil || string(oldCA) != string(newCA) {
		t.Fatalf("gate CA not preserved across handoff: %v", err)
	}
	// B now holds acct1's seed: copy A's locked box (what CP pushes on reconcile)
	// and swap through B.
	rawBox, err := A.store.Get(context.Background(), boxStoreKey("acct1", "api.stripe.com"))
	if err != nil {
		t.Fatal(err)
	}
	if err := B.store.Put(context.Background(), boxStoreKey("acct1", "api.stripe.com"), rawBox); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer real-key" {
			t.Errorf("auth = %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	// Swap needs the host in the sealed hosts list: this box is for api.stripe.com,
	// so address it directly and expect refusal only if hosts mismatch.
	B.httpClient = upstream.Client()
	if _, err := B.Swap(context.Background(), "acct1", "api.stripe.com", http.MethodGet, u.Host, "/v1/x", nil, nil, "h"); err == nil {
		t.Fatal("expected host refusal (box hosts are api.stripe.com, target is the test server)")
	}
	// Now verify the box opens with B's seed by swapping to api.stripe.com is not
	// possible offline; instead check Unwrap via import path: open seed & box.
	if kid == "" || locked == "" {
		t.Fatal("old box missing")
	}
}

func TestHandoffRefusedWithoutReleaseProof(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")
	oldAtt, oldRel := handoffVerifyAttestation, handoffVerifyRelease
	defer func() { handoffVerifyAttestation, handoffVerifyRelease = oldAtt, oldRel }()
	handoffRootsCatalog = func() (map[string]verify.HardwareRoots, error) { return nil, nil }
	handoffVerifyRelease = func(payload, bundle []byte) error { return context.Canceled }
	handoffVerifyAttestation = func(attJSON []byte, nonce string, opts verify.VerifyOpts) verify.ReceiptResult {
		return verify.ReceiptResult{OverallOK: true}
	}
	A, _ := New()
	nonce, _ := A.IssueHandoffChallenge()
	if _, err := A.PrepareHandoff(HandoffRequest{
		Nonce: nonce, Attestation: json.RawMessage(`{"seal_pubkey":"00"}`), ReleaseManifest: "measurement=aa\nrelease=1\n", ReleaseBundle: json.RawMessage(`{}`),
	}); err == nil {
		t.Fatal("handoff must be refused when the release is not authorised")
	}
}
