// Package seal encrypts and authenticates data using XChaCha20-Poly1305.
package seal

import (
	"fmt"

	cha "golang.org/x/crypto/chacha20poly1305"

	"github.com/temaelkin/qwertify2/internal/randbytes"
)

// Encrypt encrypts plaintext using a 32-byte key and a fresh random nonce.
// The returned data contains a 24-byte nonce followed by the ciphertext
// and a 16-byte authentication tag.
func Encrypt(key, plaintext []byte) (ciphertext []byte, err error) {
	aead, err := cha.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("create AEAD: %w", err)
	}

	nonce, err := randbytes.Generate(aead.NonceSize())
	if err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	return aead.Seal(nonce, nonce, plaintext, nil), nil
}

// Decrypt decrypts and authenticates data produced by Encrypt using a
// 32-byte key. It returns an error and no plaintext if the key is invalid,
// the data is malformed, or authentication fails.
func Decrypt(key, ciphertext []byte) (plaintext []byte, err error) {
	aead, err := cha.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("create AEAD: %w", err)
	}

	if len(ciphertext) < aead.NonceSize() {
		return nil, fmt.Errorf("encrypted data is too short")
	}

	nonce, ciphertext := ciphertext[:aead.NonceSize()], ciphertext[aead.NonceSize():]

	plaintext, err = aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}

	return plaintext, nil
}
