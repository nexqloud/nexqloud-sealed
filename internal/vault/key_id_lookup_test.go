package vault

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestImportMakesBoxesFindableByKeyID(t *testing.T) {
	t.Setenv("NEXQLOUD_DEV", "1")

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer real-key" {
			t.Errorf("auth = %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusOK)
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
	pub, err := ParseSealPublicKey(v.SealPublicKey())
	if err != nil {
		t.Fatal(err)
	}

	type sealedBox struct {
		service string
		keyID   string
		locked  string
		wrapped string
	}
	var boxes []sealedBox
	for _, service := range []string{host, "api.github.com"} {
		env, err := WrapSealedKey(pub, SealedKeyPayload{
			AccountID: "acct1", Hosts: []string{service}, Auth: AuthSpec{Kind: "bearer"}, Key: "real-key",
		})
		if err != nil {
			t.Fatal(err)
		}
		keyID, locked, wrapped, err := v.SealKeyLocked("acct1", service, env, "")
		if err != nil {
			t.Fatalf("seal %s: %v", service, err)
		}
		boxes = append(boxes, sealedBox{service: service, keyID: keyID, locked: locked, wrapped: wrapped})
	}

	// A restarted vault on an empty store restores every secret through import.
	v2, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range boxes {
		if _, _, err := v2.ImportLockedBox("acct1", b.service, b.keyID, b.locked, b.wrapped); err != nil {
			t.Fatalf("import %s: %v", b.service, err)
		}
		rec, gotHost, err := v2.GetBoxByKeyID("acct1", b.keyID)
		if err != nil {
			t.Fatalf("find by key id %s: %v", b.keyID, err)
		}
		if gotHost != b.service || rec.KeyID != b.keyID || !rec.Locked || rec.LockedBox != b.locked {
			t.Fatalf("key id record for %s = (%q, %+v)", b.service, gotHost, rec)
		}
		byHost, err := v2.GetBox("acct1", b.service)
		if err != nil {
			t.Fatalf("host record %s: %v", b.service, err)
		}
		if byHost.KeyID != b.keyID || byHost.LockedBox != b.locked {
			t.Fatalf("host record for %s = %+v", b.service, byHost)
		}
	}

	v2.httpClient = upstream.Client()
	if _, err := v2.Swap(context.Background(), "acct1", host, http.MethodGet, host, "/v1/x", nil, nil, "h"); err != nil {
		t.Fatalf("swap from host record after import: %v", err)
	}
}
