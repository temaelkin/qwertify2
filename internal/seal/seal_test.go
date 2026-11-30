package seal

import (
	"bytes"
	"testing"

	cha "golang.org/x/crypto/chacha20poly1305"
)

func TestEncryptDecryptRightKey(t *testing.T) {
	key := bytes.Repeat([]byte{'a'}, 32)

	msg := "Hello, may I speak to Mr. Gopher Gopherson?"

	ciphertext, err := Encrypt(key, []byte(msg))
	if err != nil {
		t.Fatalf("Encrypt() returned an unexpected error: %v", err)
	}

	plaintext, err := Decrypt(key, ciphertext)
	if err != nil {
		t.Fatalf("Decrypt() returned an unexpected error: %v", err)
	}

	if msg != string(plaintext) {
		t.Errorf("Decrypt() = %q, want %q", plaintext, msg)
	}
}

func TestDecryptWrongKey(t *testing.T) {
	keyRight := bytes.Repeat([]byte{'a'}, 32)
	keyWrong := bytes.Repeat([]byte{'b'}, 32)

	msg := "Yes, I am Gopher Gopherson. Can I help you?"

	ciphertext, err := Encrypt(keyRight, []byte(msg))
	if err != nil {
		t.Fatalf("Encrypt() returned an unexpected error: %v", err)
	}

	plaintext, err := Decrypt(keyWrong, ciphertext)
	if err == nil || plaintext != nil {
		t.Fatalf("Decrypt() = (%v, %v), want nil plaintext and an error", plaintext, err)
	}
}

func TestDecryptMalformedCiphertext(t *testing.T) {
	key := bytes.Repeat([]byte{'a'}, 32)

	msg := "Mr. Gopherson, I am here for revenge."

	ciphertext, err := Encrypt(key, []byte(msg))
	if err != nil {
		t.Fatalf("Encrypt() returned an unexpected error: %v", err)
	}

	ciphertextBad := bytes.Clone(ciphertext)
	ciphertextBad[len(ciphertextBad)-1] ^= 1

	plaintext, err := Decrypt(key, ciphertextBad)
	if err == nil || plaintext != nil {
		t.Fatalf("Decrypt() = (%v, %v), want nil plaintext and an error", plaintext, err)
	}
}

func TestDecryptTruncatedCiphertext(t *testing.T) {
	key := bytes.Repeat([]byte{'a'}, cha.KeySize)
	ciphertext, err := Encrypt(key, []byte("Mr. Gopherson, I am here for revenge."))
	if err != nil {
		t.Fatalf("Encrypt() returned an unexpected error: %v", err)
	}

	tests := []struct {
		name       string
		ciphertext []byte
	}{
		{name: "nil", ciphertext: nil},
		{name: "shorter than nonce", ciphertext: ciphertext[:cha.NonceSizeX-1]},
		{name: "nonce only", ciphertext: ciphertext[:cha.NonceSizeX]},
		{name: "missing last byte", ciphertext: ciphertext[:len(ciphertext)-1]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plaintext, err := Decrypt(key, tt.ciphertext)
			if err == nil || plaintext != nil {
				t.Fatalf("Decrypt() = (%v, %v), want nil plaintext and an error", plaintext, err)
			}
		})
	}
}

func TestInvalidKeyLength(t *testing.T) {
	msg := []byte("You are too late, child. You can not change the past.")
	ciphertext, err := Encrypt(bytes.Repeat([]byte{'a'}, cha.KeySize), msg)
	if err != nil {
		t.Fatalf("Encrypt() returned an unexpected error: %v", err)
	}

	tests := []struct {
		name    string
		keySize int
	}{
		{name: "short key", keySize: cha.KeySize - 1},
		{name: "long key", keySize: cha.KeySize + 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key := bytes.Repeat([]byte{'a'}, tt.keySize)
			t.Run("Encrypt", func(t *testing.T) {
				ciphertext, err := Encrypt(key, msg)
				if err == nil || ciphertext != nil {
					t.Fatalf("Encrypt() = (%v, %v), want nil ciphertext and an error", ciphertext, err)
				}
			})
			t.Run("Decrypt", func(t *testing.T) {
				plaintext, err := Decrypt(key, ciphertext)
				if err == nil || plaintext != nil {
					t.Fatalf("Decrypt() = (%v, %v), want nil plaintext and an error", plaintext, err)
				}
			})
		})
	}
}
