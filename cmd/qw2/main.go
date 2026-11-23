// qw2 (qwertify2) is a CLI password manager.
package main

import (
	"fmt"
	"log"
	"os"

	"github.com/temaelkin/qwertify2/internal/kdf"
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
		SaltLength: 16,
		KeyLength:  32,
	}

	_, _, _ = kdf.GenFromPassword(args[0], p)

	return nil
}
