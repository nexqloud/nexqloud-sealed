package vault

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// CanonicalPath normalizes an upstream request path so rules and the forwarded
// request always see the same spelling. It rejects paths that cannot be
// normalized safely: relative paths, control characters, backslashes, encoded
// separators, and dot segments that escape the root.
func CanonicalPath(raw string) (string, error) {
	if raw == "" {
		return "/", nil
	}
	if !strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("path must start with /")
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b < 0x20 || b == 0x7f || b == '\\' {
			return "", fmt.Errorf("path contains an invalid character")
		}
	}

	pathPart := raw
	queryPart := ""
	hasQuery := false
	if idx := strings.IndexByte(raw, '?'); idx >= 0 {
		pathPart = raw[:idx]
		queryPart = raw[idx+1:]
		hasQuery = true
	}

	decoded, err := decodePath(pathPart)
	if err != nil {
		return "", err
	}
	trailingSlash := strings.HasSuffix(decoded, "/") && decoded != "/"
	segments := strings.Split(strings.Trim(decoded, "/"), "/")
	out := make([]string, 0, len(segments))
	for _, seg := range segments {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(out) == 0 {
				return "", fmt.Errorf("path escapes the root")
			}
			out = out[:len(out)-1]
		default:
			out = append(out, seg)
		}
	}
	canonical := "/" + strings.Join(out, "/")
	if trailingSlash && canonical != "/" {
		canonical += "/"
	}
	canonical = encodePath(canonical)
	if hasQuery {
		canonical += "?" + queryPart
	}
	return canonical, nil
}

// decodePath percent-decodes the path. Registered separators and control
// characters are refused so an encoded slash cannot change the endpoint.
func decodePath(path string) (string, error) {
	if !utf8.ValidString(path) {
		return "", fmt.Errorf("path is not valid utf-8")
	}
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c != '%' {
			b.WriteByte(c)
			continue
		}
		if i+2 >= len(path) {
			return "", fmt.Errorf("bad percent escape")
		}
		hi, ok1 := hexVal(path[i+1])
		lo, ok2 := hexVal(path[i+2])
		if !ok1 || !ok2 {
			return "", fmt.Errorf("bad percent escape")
		}
		d := hi<<4 | lo
		if d == '/' || d == '\\' || d < 0x20 || d == 0x7f {
			return "", fmt.Errorf("encoded separator or control character")
		}
		b.WriteByte(d)
		i += 2
	}
	return b.String(), nil
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func encodePath(path string) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		c := path[i]
		if isPathChar(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0f])
		}
	}
	return b.String()
}

func isPathChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '-', '.', '_', '~', '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '@', '/':
		return true
	}
	return false
}

// buildUpstreamURL constructs the upstream URL from the sealed key's host and
// the canonical path, refusing anything that could change the destination.
func buildUpstreamURL(targetHost, path string) (string, error) {
	if targetHost == "" {
		return "", fmt.Errorf("empty target host")
	}
	if strings.ContainsAny(targetHost, "/@\\ \t\r\n?#") {
		return "", fmt.Errorf("invalid target host")
	}
	if strings.ContainsAny(path, "\r\n") {
		return "", fmt.Errorf("invalid path")
	}
	canonical, err := CanonicalPath(path)
	if err != nil {
		return "", err
	}
	if canonical != path {
		return "", fmt.Errorf("path is not canonical")
	}
	return "https://" + targetHost + canonical, nil
}
