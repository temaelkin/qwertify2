// qw2 (qwertify2) is a CLI password manager.
package main

import (
	"fmt"
	"log"
	"os"

	"github.com/temaelkin/qwertify2/internal/kdf"
	"github.com/temaelkin/qwertify2/internal/seal"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func run(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("no arguments")
	}

	p := &kdf.Params{
		Memory:     512 * 1024,
		Iterations: 4,
		Threads:    4,
	}

	key, _, err := kdf.GenerateFromPassword(args[0], p)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}

	msg := "Again and again."

	ciphertext, err := seal.Encrypt(key, []byte(msg))
	if err != nil {
		return fmt.Errorf("encrypt message: %w", err)
	}

	plaintext, err := seal.Decrypt(key, ciphertext)
	if err != nil {
		return fmt.Errorf("decrypt message: %w", err)
	}

	fmt.Println(string(plaintext))

	return nil
}
