package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// bodyField reads a numeric field from a provider request body, respecting the
// Content-Type the provider actually uses. Returns ok=false when the field is
// absent or the body cannot be read.
func bodyField(body []byte, headers http.Header, field string) (float64, bool) {
	if len(body) == 0 || field == "" {
		return 0, false
	}
	ct := headers.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
		params = nil
	}
	mediaType = strings.ToLower(mediaType)

	switch mediaType {
	case "application/json", "text/json", "":
		if v, ok := jsonField(body, field); ok {
			return v, true
		}
		// A body declared as something unparseable may still be form data;
		// only fall back when the content type was missing.
		if mediaType == "" {
			if v, ok := formField(body, field); ok {
				return v, true
			}
		}
		return 0, false
	case "application/x-www-form-urlencoded":
		return formField(body, field)
	case "multipart/form-data":
		boundary := ""
		if params != nil {
			boundary = params["boundary"]
		}
		return multipartField(body, boundary, field)
	default:
		return 0, false
	}
}

func formField(body []byte, field string) (float64, bool) {
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return 0, false
	}
	// A repeated field is ambiguous: refuse to pick one value, because the
	// upstream could read the other. The rule treats this as an unreadable
	// field (fail closed toward ask).
	if len(vals[field]) != 1 {
		return 0, false
	}
	return numericString(vals[field][0])
}

func multipartField(body []byte, boundary, field string) (float64, bool) {
	if boundary == "" {
		return 0, false
	}
	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	var found *float64
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, false
		}
		if part.FormName() == field {
			data, err := io.ReadAll(io.LimitReader(part, 4096))
			part.Close()
			if err != nil || found != nil {
				return 0, false // repeated field is ambiguous
			}
			v, ok := numericString(strings.TrimSpace(string(data)))
			if !ok {
				return 0, false
			}
			found = &v
			continue
		}
		part.Close()
	}
	if found == nil {
		return 0, false
	}
	return *found, true
}

var errDuplicateJSONKey = errors.New("duplicate json key")

// decodeJSONStrict parses JSON while rejecting duplicate object keys at any
// depth, so two parsers can never disagree about a field's value.
func decodeJSONStrict(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); ok {
		switch delim {
		case '{':
			out := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, errors.New("invalid json object key")
				}
				if _, dup := out[key]; dup {
					return nil, errDuplicateJSONKey
				}
				v, err := decodeJSONStrict(dec)
				if err != nil {
					return nil, err
				}
				out[key] = v
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return out, nil
		case '[':
			out := []any{}
			for dec.More() {
				v, err := decodeJSONStrict(dec)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return out, nil
		}
	}
	return tok, nil
}

func jsonField(body []byte, field string) (float64, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	root, err := decodeJSONStrict(dec)
	if err != nil {
		return 0, false
	}
	var cur any = root
	for _, seg := range strings.Split(field, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return 0, false
		}
		cur, ok = m[seg]
		if !ok {
			return 0, false
		}
	}
	switch v := cur.(type) {
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	case string:
		return numericString(v)
	default:
		return 0, false
	}
}

func numericString(raw string) (float64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, false
	}
	return f, true
}
