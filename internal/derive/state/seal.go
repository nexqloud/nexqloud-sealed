package state

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

func Seal(dek, plaintext []byte) []byte {
	return SealAAD(dek, plaintext, nil)
}

// SealAAD seals plaintext and authenticates aad alongside it, so a ciphertext
// copied to another record name fails to open.
func SealAAD(dek, plaintext, aad []byte) []byte {
	aead, err := chacha20poly1305.NewX(dek)
	if err != nil {
		panic(fmt.Sprintf("chacha20poly1305.NewX: %v", err))
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		panic(fmt.Sprintf("generate nonce: %v", err))
	}

	ciphertext := aead.Seal(nil, nonce, plaintext, aad)
	return append(nonce, ciphertext...)
}

func Open(dek, blob []byte) ([]byte, error) {
	return OpenAAD(dek, blob, nil)
}

func OpenAAD(dek, blob, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return nil, err
	}

	nonceSize := aead.NonceSize()
	if len(blob) < nonceSize {
		return nil, errors.New("blob too short")
	}

	nonce := blob[:nonceSize]
	ciphertext := blob[nonceSize:]
	return aead.Open(nil, nonce, ciphertext, aad)
}

func Zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
