// Package kdf derives keys from passwords using Argon2id.
package kdf

import (
	"crypto/rand"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	minMemory = 1024
	maxMemory = 1024 * 1024

	maxThreads    = 4
	maxIterations = 10

	// SaltLength is the required salt length in bytes.
	SaltLength = 16
	// KeyLength is the derived key length in bytes.
	KeyLength = 32
)

// Params defines the Argon2id settings.
type Params struct {
	Memory     uint32
	Iterations uint32
	Threads    uint8
}

func generateSalt(l uint32) ([]byte, error) {
	salt := make([]byte, l)

	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("failed to generate salt: %w", err)
	}
	return salt, nil
}

func validateParams(p *Params) error {
	if p == nil {
		return fmt.Errorf("nil pointer to Params")
	}
	if p.Memory < minMemory || p.Memory > maxMemory {
		return fmt.Errorf(
			"memory out of range: got %d Kib, want %d...%d",
			p.Memory, minMemory, maxMemory,
		)
	}
	if p.Threads < 1 || p.Threads > maxThreads {
		return fmt.Errorf(
			"threads out of range: got %d, want 1...%d",
			p.Threads, maxThreads,
		)
	}
	if p.Iterations < 1 || p.Iterations > maxIterations {
		return fmt.Errorf(
			"iterations out of range: got %d, want 1...%d",
			p.Iterations, maxIterations,
		)
	}
	return nil
}

// GenerateFromPassword derives a NEW key from password using a newly generated random salt.
// It returns the derived key and the salt.
// The salt and parameters must be retained to derive the same key again.
func GenerateFromPassword(password string, p *Params) (key []byte, salt []byte, err error) {
	salt, err = generateSalt(SaltLength)
	if err != nil {
		return nil, nil, fmt.Errorf("generateSalt: %w", err)
	}

	key, err = Derive(password, salt, p)
	if err != nil {
		return nil, nil, fmt.Errorf("derive key: %w", err)
	}

	return key, salt, nil
}

// Derive validates password, salt and parameters
// and calls Argon2id to derive a key from them.
// Used for key generation and authentication.
func Derive(password string, salt []byte, p *Params) (key []byte, err error) {
	err = validateParams(p)
	if err != nil {
		return nil, fmt.Errorf("validateParams: %w", err)
	}
	if password == "" {
		return nil, fmt.Errorf("password can not be empty")
	}
	if len(salt) != SaltLength {
		return nil, fmt.Errorf(
			"salt length %d must be SaltLength size %d",
			len(salt), SaltLength,
		)
	}

	key = argon2.IDKey(
		[]byte(password),
		salt,
		p.Iterations,
		p.Memory,
		p.Threads,
		KeyLength,
	)

	return key, nil
}
