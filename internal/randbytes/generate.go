// Package randbytes generates cryptographically secure random bytes.
package randbytes

import (
	"crypto/rand"
	"fmt"
)

// Generate returns length cryptographically secure random bytes.
// It returs an error if length is negative.
func Generate(length int) ([]byte, error) {
	if length < 0 {
		return nil, fmt.Errorf("negative length given")
	}

	buf := make([]byte, length)

	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("failed to generate random bytes: %w", err)
	}
	return buf, nil
}
