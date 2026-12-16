package vault

import (
	"crypto/ecdh"
	"testing"
)

func wrapTestKey(t *testing.T, pub *ecdh.PublicKey, account string, hosts []string, key string) []byte {
	t.Helper()
	env, err := WrapSealedKey(pub, SealedKeyPayload{
		AccountID: account,
		Hosts:     hosts,
		Auth:      AuthSpec{Kind: "bearer"},
		Key:       key,
	})
	if err != nil {
		t.Fatalf("wrap test key: %v", err)
	}
	return env
}
