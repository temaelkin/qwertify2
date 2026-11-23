// Package kdf derives keys from passwords using Argon2id.
package kdf

import (
	"crypto/rand"
	"fmt"

	"golang.org/x/crypto/argon2"
)

// Params defines the Argon2id settings and the salt and key lengths.
type Params struct {
	Memory     uint32
	Iterations uint32
	Threads    uint8
	SaltLength uint32
	KeyLength  uint32
}

func genSalt(l uint32) []byte {
	salt := make([]byte, l)

	rand.Read(salt)
	return salt
}

// GenFromPassword derives a key from pwd using a newly generated random salt.
// It returns the derived key and the salt.
// The salt and parameters must be retained to derive the same key again.
func GenFromPassword(pwd string, p *Params) (hash []byte, salt []byte, err error) {
	if pwd == "" {
		return nil, nil, fmt.Errorf("password can not be empty")
	}

	salt = genSalt(p.SaltLength)

	hash = argon2.IDKey(
		[]byte(pwd),
		salt,
		p.Iterations,
		p.Memory,
		p.Threads,
		p.KeyLength,
	)

	return hash, salt, nil
}
