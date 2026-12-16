package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"nexqloud-sealed/internal/vault"
	pkgverify "nexqloud-sealed/pkg/verify"
)

type attestResp struct {
	Dev         bool   `json:"dev"`
	SealPubkey  string `json:"seal_pubkey"`
	Measurement string `json:"measurement"`
}

type gateResp struct {
	status   int
	decision string
	receipt  string
}

func main() {
	enclave := flag.String("enclave", "", "vault base URL (e.g. http://127.0.0.1:8080)")
	das := flag.String("das", "", "das-service public URL (e.g. http://127.0.0.1:8098)")
	key := flag.String("key", "", "stand-in (das_) key")
	service := flag.String("service", "httpbin.org", "target host")
	account := flag.String("account", "harness", "account id")
	flag.Parse()

	if *enclave == "" || *das == "" || *key == "" {
		fmt.Fprintf(os.Stderr, "usage: harness --enclave <url> --das <url> --key <das_key> [--service <host>] [--account <id>]\n")
		os.Exit(1)
	}

	failed := false
	check := func(name string, ok bool, detail string) {
		status := "PASS"
		if !ok {
			status = "FAIL"
			failed = true
		}
		fmt.Printf("[%s] %s: %s\n", status, name, detail)
	}

	nonce := strings.Repeat("00", 32)
	att := getJSON[attestResp](*enclave + "/attest?nonce=" + nonce)
	if att.Dev {
		check("attest", true, "dev mode (no SEV-SNP), measurement="+att.Measurement)
	} else {
		check("attest", att.Measurement != "", "real SEV-SNP attestation, measurement="+att.Measurement)
	}

	keyID := ""
	if pub, err := vault.ParseSealPublicKey(att.SealPubkey); err != nil {
		check("seal", false, err.Error())
	} else {
		env, err := vault.WrapSealedKey(pub, vault.SealedKeyPayload{
			AccountID: *account,
			Hosts:     []string{*service},
			Auth:      vault.AuthSpec{Kind: "bearer"},
			Key:       "sk_test_harness",
		})
		if err != nil {
			check("seal", false, err.Error())
		} else {
			keyID = postKey(*enclave, *account, *service, env)
			check("seal", keyID != "", "key sealed, key_id="+keyID)
		}
	}

	putRule(*das, *key, *service)
	check("rule", true, "rule set (refund > 100 ask, else allow)")

	allow := gatedCall(*das, *key, http.MethodPost, *service, "/post", `{"amount":40}`)
	check("allow ($40 refund)", allow.status == http.StatusOK, fmt.Sprintf("http=%d", allow.status))

	ask := gatedCall(*das, *key, http.MethodPost, *service, "/v1/refunds", `{"amount":250}`)
	check("ask ($250 refund)", ask.status == http.StatusForbidden && ask.decision == "ask", fmt.Sprintf("http=%d decision=%s", ask.status, ask.decision))

	refuse := gatedCall(*das, *key, http.MethodDelete, *service, "/v1/refunds", `{"amount":40}`)
	check("refuse (delete)", refuse.status == http.StatusForbidden && refuse.decision == "refuse", fmt.Sprintf("http=%d decision=%s", refuse.status, refuse.decision))

	if allow.receipt == "" {
		check("receipt", false, "allow call returned no receipt")
	} else {
		res := pkgverify.VerifySwapReceipt([]byte(allow.receipt), pkgverify.VerifyOpts{})
		sigOK := false
		for _, c := range res.Checks {
			if c.ID == "signature_valid" {
				sigOK = c.OK
			}
		}
		check("receipt signature", sigOK, "signed by enclave key, log_index="+res.LogIndex)
	}

	if failed {
		os.Exit(1)
	}
	fmt.Println("HARNESS OK")
}

func getJSON[T any](url string) T {
	var zero T
	resp, err := http.Get(url)
	if err != nil {
		return zero
	}
	defer resp.Body.Close()
	_ = json.NewDecoder(resp.Body).Decode(&zero)
	return zero
}

func postKey(enclave, account, service string, envelope []byte) string {
	body, err := json.Marshal(map[string]string{
		"account_id": account,
		"service":    service,
		"ciphertext": base64.StdEncoding.EncodeToString(envelope),
	})
	if err != nil {
		return ""
	}
	resp, err := http.Post(enclave+"/v1/keys", "application/json", bytes.NewReader(body))
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var out struct {
		KeyID string `json:"key_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out.KeyID
}

func putRule(das, key, service string) {
	rule := fmt.Sprintf("rules:\n  - service: %s\n    methods: [POST]\n    path: /v1/refunds\n    field: amount\n    gt: 100\n    decision: ask\n  - service: %s\n    methods: [POST]\n    path: /post\n    decision: allow\n", service, service)
	req, err := http.NewRequest(http.MethodPut, das+"/gate/rules", strings.NewReader(rule))
	if err != nil {
		return
	}
	req.Header.Set("X-API-Key", key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func gatedCall(das, key, method, host, path, body string) gateResp {
	req, err := http.NewRequest(method, das+"/gate", strings.NewReader(body))
	if err != nil {
		return gateResp{status: -1}
	}
	req.Header.Set("X-API-Key", key)
	req.Header.Set("X-Gate-Host", host)
	req.Header.Set("X-Gate-Path", path)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return gateResp{status: -1}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	out := gateResp{status: resp.StatusCode}
	if rec := resp.Header.Get("X-Gate-Receipt"); rec != "" {
		if raw, err := base64.StdEncoding.DecodeString(rec); err == nil {
			out.receipt = string(raw)
		}
	}
	var d struct {
		Decision string `json:"decision"`
	}
	if json.Unmarshal(b, &d) == nil {
		out.decision = d.Decision
	}
	return out
}
