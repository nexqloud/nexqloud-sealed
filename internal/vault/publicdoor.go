package vault

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// NewPublicListener serves only the public gate surface: /s/{service}/{rest},
// {service}.<publicHost>/{rest}, /health and /attest. Everything else is 404.
func NewPublicListener(door *Door, publicHost string, health, attest http.Handler) http.Handler {
	publicHost = strings.ToLower(strings.TrimSpace(publicHost))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			if health != nil {
				health.ServeHTTP(w, r)
				return
			}
		case "/attest":
			if attest != nil {
				attest.ServeHTTP(w, r)
				return
			}
		}
		host := requestHost(r.Host)
		if publicHost != "" && strings.HasSuffix(host, "."+publicHost) {
			service := strings.TrimSuffix(host, "."+publicHost)
			if service != "" && !strings.Contains(service, ".") {
				door.ServePublic(w, r, service, r.URL.RequestURI())
				return
			}
			http.NotFound(w, r)
			return
		}
		service, rest, ok := pathService(r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		door.ServePublic(w, r, service, rest)
	})
}

func requestHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

// pathService splits /s/{service}/{rest} and keeps the query on the rest.
func pathService(r *http.Request) (string, string, bool) {
	path := r.URL.EscapedPath()
	if !strings.HasPrefix(path, "/s/") {
		return "", "", false
	}
	tail := strings.TrimPrefix(path, "/s/")
	if tail == "" {
		return "", "", false
	}
	service := tail
	rest := "/"
	if i := strings.IndexByte(tail, '/'); i >= 0 {
		service = tail[:i]
		rest = tail[i:]
	}
	if service == "" {
		return "", "", false
	}
	if decoded, err := url.PathUnescape(service); err == nil {
		service = decoded
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		rest += "?" + r.URL.RawQuery
	}
	return service, rest, true
}
