package skytale

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const installing = `
mkdir -p "$SKYTALE_HOME/bin"
printf '%s' "$*" > "$SKYTALE_HOME/installer_args"
printf '#!/bin/sh\necho "ran $*"\n' > "$SKYTALE_HOME/bin/skytale"
chmod +x "$SKYTALE_HOME/bin/skytale"
echo installer chatter
`

func env(pairs map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := pairs[k]; return v, ok }
}

func launcher(t *testing.T, installer string) *Launcher {
	home := t.TempDir()
	return &Launcher{Home: home, Installer: []byte(installer), Shell: "bash",
		Env: []string{"PATH=/usr/bin:/bin", "SKYTALE_HOME=" + home}}
}

func TestHomeIsSkytaleHomeElseDotSkytaleUnderHome(t *testing.T) {
	l, err := FromEnv(env(map[string]string{"SKYTALE_HOME": "/opt/s", "HOME": "/h"}), nil, nil)
	if err != nil || l.Home != "/opt/s" {
		t.Fatalf("got %v, %v", l, err)
	}
	l, err = FromEnv(env(map[string]string{"HOME": "/h"}), nil, nil)
	if err != nil || l.Home != filepath.Join("/h", HomeDir) || l.Env[len(l.Env)-1] != "SKYTALE_HOME=/h/"+HomeDir {
		t.Fatalf("got %v, %v", l, err)
	}
}

func TestMissingOrRelativeHomeIsRefused(t *testing.T) {
	for _, pairs := range []map[string]string{{}, {"SKYTALE_HOME": "rel/dir", "HOME": "/h"}} {
		if _, err := FromEnv(env(pairs), nil, nil); err == nil {
			t.Fatalf("%v was accepted", pairs)
		}
	}
}

func TestMissingScannerIsInstalledCliOnlyThenNeverAgain(t *testing.T) {
	l := launcher(t, installing)
	if err := l.EnsureInstalled(); err != nil {
		t.Fatal(err)
	}
	args, _ := os.ReadFile(filepath.Join(l.Home, "installer_args"))
	if string(args) != InstallerArgs[len(InstallerArgs)-1] {
		t.Fatalf("installer got %q", args)
	}
	os.Remove(filepath.Join(l.Home, "installer_args"))
	l.Installer = []byte("exit 9")
	if err := l.EnsureInstalled(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(l.Home, "installer_args")); err == nil {
		t.Fatal("the installer ran for an installed scanner")
	}
}

func TestFailedOrEmptyInstallIsNamed(t *testing.T) {
	for installer, said := range map[string]string{"exit 4": "exit status 4", "true": "left no"} {
		err := launcher(t, installer).EnsureInstalled()
		if err == nil || !strings.Contains(err.Error(), said) {
			t.Fatalf("%q: got %v", installer, err)
		}
	}
}

func TestCommandBecomesTheScannerWithArgumentsUntouched(t *testing.T) {
	l := launcher(t, installing)
	if err := l.EnsureInstalled(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "run", "./cmd/skytale", "search", "x")
	cmd.Env = append(os.Environ(), "SKYTALE_HOME="+l.Home)
	out, err := cmd.Output()
	if err != nil || string(out) != "ran search x\n" {
		t.Fatalf("got %q, %v", out, err)
	}
}

func TestEmbeddedInstallerIsTheScannerInstaller(t *testing.T) {
	if !strings.Contains(string(Installer), `SKYTALE_HOME="${SKYTALE_HOME:-$HOME/`+HomeDir+`}"`) ||
		!strings.Contains(string(Installer), "--cli-only|") {
		t.Fatal("the embedded install.sh is not the scanner installer the launcher expects")
	}
}
