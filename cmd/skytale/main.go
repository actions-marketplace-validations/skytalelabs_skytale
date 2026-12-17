// Command skytale installs the Skytale scanner on first run, then runs it.
package main

import (
	"fmt"
	"os"

	"github.com/skytalelabs/skytale"
)

func main() {
	launcher, err := skytale.FromEnv(os.LookupEnv, os.Environ(), skytale.Installer)
	if err == nil {
		err = launcher.EnsureInstalled()
	}
	if err == nil {
		err = launcher.Exec(os.Args[1:])
	}
	fmt.Fprintf(os.Stderr, "skytale: %v\n", err)
	os.Exit(1)
}
