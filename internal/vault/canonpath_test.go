package vault

import "testing"

func TestCanonicalPathNormalizes(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/v1/refunds", "/v1/refunds"},
		{"/v1//refunds", "/v1/refunds"},
		{"/v1/./refunds", "/v1/refunds"},
		{"/v1/charge/../refunds", "/v1/refunds"},
		{"/v1/%72efunds", "/v1/refunds"},
		{"/v1/refunds/", "/v1/refunds/"},
		{"/v1/refunds?expand=charge", "/v1/refunds?expand=charge"},
		{"/", "/"},
		{"//v1///refunds", "/v1/refunds"},
	}
	for _, tc := range cases {
		got, err := CanonicalPath(tc.in)
		if err != nil {
			t.Errorf("CanonicalPath(%q) error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("CanonicalPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCanonicalPathRefusesOddSpellings(t *testing.T) {
	bad := []string{
		"@evil.com/x",
		"//evil.com/x", // collapses to /evil.com/x: allowed by canonical form, but never a host change
		"/v1/%2fetc",
		"/v1/%5cetc",
		"/v1/refunds\x00",
		"/v1\\refunds",
		"/v1/../../etc",
		"/v1/%zz",
	}
	for _, in := range bad {
		if in == "//evil.com/x" {
			got, err := CanonicalPath(in)
			if err != nil || got != "/evil.com/x" {
				t.Errorf("CanonicalPath(%q) = %q, %v; want /evil.com/x path on same host", in, got, err)
			}
			continue
		}
		if got, err := CanonicalPath(in); err == nil {
			t.Errorf("CanonicalPath(%q) = %q, want error", in, got)
		}
	}
}

func TestBuildUpstreamURLRefusesHostTakeover(t *testing.T) {
	if _, err := buildUpstreamURL("api.stripe.com", "/v1/refunds"); err != nil {
		t.Fatalf("valid target rejected: %v", err)
	}
	for _, tc := range []struct{ host, path string }{
		{"api.stripe.com", "@evil.com/x"},
		{"api.stripe.com@evil.com", "/x"},
		{"evil.com/x", "/y"},
		{"api.stripe.com", "//evil.com/x"},
		{"api.stripe.com", "/v1/../refunds"},
		{"api.stripe.com", "/v1/refunds\r\nHost: evil.com"},
	} {
		if got, err := buildUpstreamURL(tc.host, tc.path); err == nil {
			t.Errorf("buildUpstreamURL(%q,%q) = %q, want error", tc.host, tc.path, got)
		}
	}
}
