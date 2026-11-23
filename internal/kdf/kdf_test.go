package kdf

import (
	"bytes"
	"testing"

	"golang.org/x/crypto/argon2"
)

func TestGenFromPasswordHashMatching(t *testing.T) {
	p := &Params{
		Memory:     1024,
		Iterations: 1,
		Threads:    1,
		SaltLength: 16,
		KeyLength:  32,
	}

	pwd := "qwerty"

	hash, salt, err := GenFromPassword(pwd, p)
	if err != nil {
		t.Fatalf("GenFromPassword() returned an unexpected error: %v", err)
	}

	hashRaw := argon2.IDKey(
		[]byte(pwd),
		salt,
		p.Iterations,
		p.Memory,
		p.Threads,
		p.KeyLength,
	)

	if !bytes.Equal(hash, hashRaw) {
		t.Error("hashes from raw Argon and GenFromPassword do not match")
	}
}

func TestGenFromPasswordUniqueSalt(t *testing.T) {
	p := &Params{
		Memory:     1024,
		Iterations: 1,
		Threads:    1,
		SaltLength: 16,
		KeyLength:  32,
	}

	pwd := "qwerty"

	_, salt1, err := GenFromPassword(pwd, p)
	if err != nil {
		t.Fatalf("GenFromPassword() returned an unexpected error: %v", err)
	}
	_, salt2, err := GenFromPassword(pwd, p)
	if err != nil {
		t.Fatalf("GenFromPassword() returned an unexpected error: %v", err)
	}

	if bytes.Equal(salt1, salt2) {
		t.Error("resulting salt must be unique")
	}
}

func TestGenFromPasswordEmptyPassword(t *testing.T) {
	p := &Params{
		Memory:     1024,
		Iterations: 1,
		Threads:    1,
		SaltLength: 16,
		KeyLength:  32,
	}

	hash, salt, err := GenFromPassword("", p)

	if err == nil {
		t.Fatal("expected an error for an empty password")
	}
	if hash != nil {
		t.Error("expected nil hash for an empty password")
	}
	if salt != nil {
		t.Error("expected nil salt for an empty password")
	}
}

func TestGenFromPasswordLengths(t *testing.T) {
	tests := []struct {
		name       string
		saltLength uint32
		keyLength  uint32
	}{
		{name: "16-byte salt, 32-byte key", saltLength: 16, keyLength: 32},
		{name: "32-byte salt, 64-byte key", saltLength: 32, keyLength: 64},
		{name: "24-byte salt, 16-byte key", saltLength: 24, keyLength: 16},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Params{
				Memory:     1024,
				Iterations: 1,
				Threads:    1,
				SaltLength: tt.saltLength,
				KeyLength:  tt.keyLength,
			}

			hash, salt, err := GenFromPassword("qwerty", p)
			if err != nil {
				t.Fatalf("GenFromPassword() returned an unexpected error: %v", err)
			}

			if len(hash) != int(tt.keyLength) {
				t.Errorf("key length = %d, want %d", len(hash), tt.keyLength)
			}
			if len(salt) != int(tt.saltLength) {
				t.Errorf("salt length = %d, want %d", len(salt), tt.saltLength)
			}
		})
	}
}
