package kdf

import (
	"bytes"
	"testing"

	"golang.org/x/crypto/argon2"

	"github.com/temaelkin/qwertify2/internal/randbytes"
)

func TestGenerateFromPasswordKeyMatching(t *testing.T) {
	p := &Params{
		Memory:     1024,
		Iterations: 1,
		Threads:    1,
	}

	pwd := "qwerty"

	key, salt, err := GenerateFromPassword(pwd, p)
	if err != nil {
		t.Fatalf("GenerateFromPassword() returned an unexpected error: %v", err)
	}

	keyRaw := argon2.IDKey(
		[]byte(pwd),
		salt,
		p.Iterations,
		p.Memory,
		p.Threads,
		KeyLength,
	)

	if !bytes.Equal(key, keyRaw) {
		t.Error("keys from raw Argon and GenerateFromPassword do not match")
	}

	derived, err := Derive(pwd, salt, p)
	if err != nil {
		t.Fatalf("Derive() returned an unexpected error: %v", err)
	}
	if !bytes.Equal(key, derived) {
		t.Error("Derive() did not reproduce the generated key")
	}
}

func TestDeriveKeyFromDifferentPassword(t *testing.T) {
	p := &Params{
		Memory:     1024,
		Iterations: 1,
		Threads:    1,
	}

	salt, err := randbytes.Generate(SaltLength)
	if err != nil {
		t.Fatalf("randbytes.Generate() returned and unexpected error: %v", err)
	}

	pwd1 := "qwerty"
	pwd2 := "ytrewq"

	key1, err := Derive(pwd1, salt, p)
	if err != nil {
		t.Fatalf("Derive() returned an unexpected error: %v", err)
	}

	key2, err := Derive(pwd2, salt, p)
	if err != nil {
		t.Fatalf("Derive() returned an unexpected error: %v", err)
	}

	if bytes.Equal(key1, key2) {
		t.Error("Derive() must produce two different keys")
	}
}

func TestGenerateFromPasswordUniqueSalt(t *testing.T) {
	p := &Params{
		Memory:     1024,
		Iterations: 1,
		Threads:    1,
	}

	pwd := "qwerty"

	_, salt1, err := GenerateFromPassword(pwd, p)
	if err != nil {
		t.Fatalf("GenerateFromPassword() returned an unexpected error: %v", err)
	}
	_, salt2, err := GenerateFromPassword(pwd, p)
	if err != nil {
		t.Fatalf("GenerateFromPassword() returned an unexpected error: %v", err)
	}

	if bytes.Equal(salt1, salt2) {
		t.Error("resulting salt must be unique")
	}
}

func TestGenerateFromPasswordEmptyPassword(t *testing.T) {
	p := &Params{
		Memory:     1024,
		Iterations: 1,
		Threads:    1,
	}

	key, salt, err := GenerateFromPassword("", p)

	if err == nil {
		t.Fatal("expected an error for an empty password")
	}
	if key != nil {
		t.Error("expected nil key for an empty password")
	}
	if salt != nil {
		t.Error("expected nil salt for an empty password")
	}
}

func TestGenerateFromPasswordLengths(t *testing.T) {
	p := &Params{Memory: 1024, Iterations: 1, Threads: 1}
	key, salt, err := GenerateFromPassword("qwerty", p)
	if err != nil {
		t.Fatalf("GenerateFromPassword() returned an unexpected error: %v", err)
	}
	if len(key) != KeyLength {
		t.Errorf("key length = %d, want %d", len(key), KeyLength)
	}
	if len(salt) != SaltLength {
		t.Errorf("salt length = %d, want %d", len(salt), SaltLength)
	}
}

func TestValidateParamsBoundaries(t *testing.T) {
	tests := []struct {
		name   string
		params Params
	}{
		{"minimums", Params{Memory: minMemory, Iterations: 1, Threads: 1}},
		{"maximum memory", Params{Memory: maxMemory, Iterations: 1, Threads: 1}},
		{"maximum iterations", Params{Memory: minMemory, Iterations: maxIterations, Threads: 1}},
		{"maximum threads", Params{Memory: minMemory, Iterations: 1, Threads: maxThreads}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateParams(&tt.params); err != nil {
				t.Fatalf("validateParams() rejected valid boundary: %v", err)
			}
		})
	}
}

func TestInvalidParams(t *testing.T) {
	tests := []struct {
		name   string
		params *Params
	}{
		{"nil", nil},
		{"zero memory", &Params{Memory: 0, Iterations: 1, Threads: 1}},
		{"below minimum memory", &Params{Memory: minMemory - 1, Iterations: 1, Threads: 1}},
		{"above maximum memory", &Params{Memory: maxMemory + 1, Iterations: 1, Threads: 1}},
		{"zero iterations", &Params{Memory: minMemory, Iterations: 0, Threads: 1}},
		{"above maximum iterations", &Params{Memory: minMemory, Iterations: maxIterations + 1, Threads: 1}},
		{"zero threads", &Params{Memory: minMemory, Iterations: 1, Threads: 0}},
		{"above maximum threads", &Params{Memory: minMemory, Iterations: 1, Threads: maxThreads + 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := Derive("qwerty", make([]byte, SaltLength), tt.params)
			if err == nil || key != nil {
				t.Fatalf("Derive() must return nil key and an error, got key length %d, err %v", len(key), err)
			}
			key, salt, err := GenerateFromPassword("qwerty", tt.params)
			if err == nil || key != nil || salt != nil {
				t.Fatalf("GenerateFromPassword() must return nil key, nil salt and an error, got lengths %d/%d, err %v", len(key), len(salt), err)
			}
		})
	}
}

func TestDeriveInvalidInput(t *testing.T) {
	p := &Params{Memory: minMemory, Iterations: 1, Threads: 1}
	tests := []struct {
		name     string
		password string
		salt     []byte
	}{
		{"empty password", "", make([]byte, SaltLength)},
		{"nil salt", "qwerty", nil},
		{"empty salt", "qwerty", []byte{}},
		{"short salt", "qwerty", make([]byte, SaltLength-1)},
		{"long salt", "qwerty", make([]byte, SaltLength+1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := Derive(tt.password, tt.salt, p)
			if err == nil || key != nil {
				t.Fatalf("Derive() must return nil key and an error, got key length %d, err %v", len(key), err)
			}
		})
	}
}
