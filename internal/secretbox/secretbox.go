// Package secretbox encrypts small secrets (connector credentials, TOTP
// seeds, OIDC client secrets) with AES-256-GCM. Every ciphertext is bound to
// a context string (associated data) so it cannot be swapped between rows.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

type Box struct {
	aead cipher.AEAD
	key  []byte
}

func New(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, errors.New("secretbox: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead, key: key}, nil
}

// Seal encrypts plaintext bound to context. Output: nonce || ciphertext.
func (b *Box) Seal(plaintext []byte, context string) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, plaintext, []byte(context)), nil
}

func (b *Box) Open(sealed []byte, context string) ([]byte, error) {
	ns := b.aead.NonceSize()
	if len(sealed) < ns+b.aead.Overhead() {
		return nil, errors.New("secretbox: ciphertext too short")
	}
	return b.aead.Open(nil, sealed[:ns], sealed[ns:], []byte(context))
}

// SubKey derives an independent 32-byte key for a given purpose.
func (b *Box) SubKey(purpose string) []byte {
	m := hmac.New(sha256.New, b.key)
	m.Write([]byte("netventory-subkey:" + purpose))
	return m.Sum(nil)
}
