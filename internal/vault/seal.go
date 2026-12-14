package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// sealSchema names the envelope so an opener refuses a shape it does not know.
const sealSchema = "sealed-vault-key/1"

// sealInfo keeps the key wrap in its own domain so it can never be confused with
// another derivation from the same shared secret.
const sealInfo = "sealed-vault-key/1|wrap"

var ErrEnvelope = errors.New("vault: envelope cannot be opened")

// Envelope is a real key sealed to the vault's ECDH public key: the customer's
// ephemeral half, a salt, and the AES-GCM ciphertext. Only the vault's private
// half recovers the key.
type Envelope struct {
	Schema    string `json:"schema"`
	Ephemeral string `json:"ephemeral_public_key"`
	Salt      string `json:"salt"`
	Nonce     string `json:"nonce"`
	Cipher    string `json:"ciphertext"`
}

func NewSealKey() (*ecdh.PrivateKey, error) {
	return ecdh.P256().GenerateKey(rand.Reader)
}

// DeriveSealKey derives the vault's seal key from its stable material (operator
// seed, chip secret, measurement binding). The same vault on the same hardware
// with the same measurement always gets the same seal key, so /attest's
// seal_pubkey is stable and envelopes sealed to it stay openable across
// restarts.
func DeriveSealKey(seed, chip, attestBind []byte) (*ecdh.PrivateKey, error) {
	ikm := append(append([]byte{}, seed...), chip...)
	for i := 0; i < 32; i++ {
		info := fmt.Sprintf("sealed-vault-seal/1|%d", i)
		key, err := hkdf.Key(sha256.New, ikm, attestBind, info, 32)
		if err != nil {
			return nil, err
		}
		priv, err := ecdh.P256().NewPrivateKey(key)
		if err == nil {
			return priv, nil
		}
	}
	return nil, errors.New("could not derive a valid seal key")
}

func PublicBytes(priv *ecdh.PrivateKey) []byte {
	return priv.PublicKey().Bytes()
}

// ParseSealPublicKey decodes a hex public key from /attest into something a
// customer can seal to.
func ParseSealPublicKey(hexKey string) (*ecdh.PublicKey, error) {
	raw, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, err
	}
	return ecdh.P256().NewPublicKey(raw)
}

// WrapKey seals plaintext to a public key the customer fetched from /attest. It
// is the customer-side half of the ingestion hop: the real key leaves the
// customer only as this envelope.
func WrapKey(pub *ecdh.PublicKey, plaintext []byte) ([]byte, error) {
	ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := ephemeral.ECDH(pub)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	wrapKey, err := hkdf.Key(sha256.New, shared, salt, sealInfo, 32)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(wrapKey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	env := Envelope{
		Schema:    sealSchema,
		Ephemeral: base64.StdEncoding.EncodeToString(ephemeral.PublicKey().Bytes()),
		Salt:      base64.StdEncoding.EncodeToString(salt),
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
		Cipher:    base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, plaintext, nil)),
	}
	return json.Marshal(env)
}

// UnwrapKey recovers the plaintext with the vault's private half.
func UnwrapKey(priv *ecdh.PrivateKey, raw []byte) ([]byte, error) {
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEnvelope, err)
	}
	if env.Schema != sealSchema {
		return nil, fmt.Errorf("%w: schema %q", ErrEnvelope, env.Schema)
	}
	ephemeralRaw, err := base64.StdEncoding.DecodeString(env.Ephemeral)
	if err != nil {
		return nil, fmt.Errorf("%w: ephemeral key: %v", ErrEnvelope, err)
	}
	ephemeral, err := ecdh.P256().NewPublicKey(ephemeralRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: ephemeral key: %v", ErrEnvelope, err)
	}
	shared, err := priv.ECDH(ephemeral)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEnvelope, err)
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil {
		return nil, fmt.Errorf("%w: salt: %v", ErrEnvelope, err)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("%w: nonce: %v", ErrEnvelope, err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Cipher)
	if err != nil {
		return nil, fmt.Errorf("%w: ciphertext: %v", ErrEnvelope, err)
	}
	wrapKey, err := hkdf.Key(sha256.New, shared, salt, sealInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEnvelope, err)
	}
	gcm, err := newGCM(wrapKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEnvelope, err)
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEnvelope, err)
	}
	return plaintext, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
