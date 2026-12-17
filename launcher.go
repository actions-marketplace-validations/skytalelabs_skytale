// Package skytale is the Go launcher: it installs the signed scanner
// release on first run, with the installer the site serves, then becomes it.
package skytale

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// Installer is the install.sh a release exports beside this file: the site's.
//
//go:embed install.sh
var Installer []byte

const (
	Product = "skytale"
	HomeDir = ".skytale"
)

// InstallerArgs run the installer from stdin and leave every MCP host untouched.
var InstallerArgs = []string{"-s", "--", "--cli-only"}

type Launcher struct {
	Home      string
	Installer []byte
	Shell     string
	Env       []string
}

// FromEnv picks the home the installer would: SKYTALE_HOME, else ~/.skytale; a relative one is refused.
func FromEnv(lookup func(string) (string, bool), environ []string, installer []byte) (*Launcher, error) {
	home, explicit := lookup("SKYTALE_HOME")
	if !explicit || home == "" {
		user, ok := lookup("HOME")
		if !ok || user == "" {
			return nil, errors.New("neither SKYTALE_HOME nor HOME is set")
		}
		home = filepath.Join(user, HomeDir)
	}
	if !filepath.IsAbs(home) {
		return nil, fmt.Errorf("SKYTALE_HOME must be an absolute path, not %s", home)
	}
	env := append(append([]string{}, environ...), "SKYTALE_HOME="+home)
	return &Launcher{Home: home, Installer: installer, Shell: "bash", Env: env}, nil
}

func (l *Launcher) Binary() string {
	return filepath.Join(l.Home, "bin", Product)
}

func (l *Launcher) installed() bool {
	info, err := os.Stat(l.Binary())
	return err == nil && info.Mode().IsRegular()
}

// EnsureInstalled runs the installer only when the binary is absent; its stdout goes to stderr, the MCP stream's.
func (l *Launcher) EnsureInstalled() error {
	if l.installed() {
		return nil
	}
	cmd := exec.Command(l.Shell, InstallerArgs...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.Env = bytes.NewReader(l.Installer), os.Stderr, os.Stderr, l.Env
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the installer failed: %w", err)
	}
	if !l.installed() {
		return fmt.Errorf("the installer left no %s", l.Binary())
	}
	return nil
}

// Exec replaces this process with the scanner, arguments untouched.
func (l *Launcher) Exec(args []string) error {
	return syscall.Exec(l.Binary(), append([]string{l.Binary()}, args...), l.Env)
}
