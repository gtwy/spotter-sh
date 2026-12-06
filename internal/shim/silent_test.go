// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package shim_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cacheHome is the login directory captured before HOME moves.
var cacheHome string

func TestMain(m *testing.M) {
	// Existing bash tests expect enforce. The sealed host is this process,
	// so a command inside bash cannot switch the mode.
	// rollout.Var reads that host, not a log path set only in this process.
	// The shim then writes $HOME/.local/state/spotter-sh/silent.jsonl.
	// Keep the Go caches on the real home, then point HOME and the log
	// at a temp directory before any child starts.
	if real, err := os.UserHomeDir(); err == nil && real != "" {
		cacheHome = real
		if os.Getenv("GOCACHE") == "" {
			os.Setenv("GOCACHE", filepath.Join(real, ".cache", "go-build"))
		}
		if os.Getenv("GOMODCACHE") == "" {
			os.Setenv("GOMODCACHE", filepath.Join(real, "go", "pkg", "mod"))
		}
		if os.Getenv("GOPATH") == "" {
			os.Setenv("GOPATH", filepath.Join(real, "go"))
		}
	}
	home, err := os.MkdirTemp("", "spotter-sh-silent-")
	if err != nil {
		panic(err)
	}
	os.Setenv("HOME", home)
	os.Setenv("SPOTTER_SH_SILENT_LOG", filepath.Join(home, ".local", "state", "spotter-sh", "silent.jsonl"))
	os.Setenv("SPOTTER_SH_HOST", "1")
	os.Setenv("SPOTTER_SH_MODE", "enforce")
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

// pinSilentLog points this test and its children at a log under home.
// home is a t.TempDir. Go's build cache stays where it was so a later
// recorder build does not download the standard library again.
func pinSilentLog(t *testing.T, home string) string {
	t.Helper()
	if strings.TrimSpace(home) == "" {
		home = t.TempDir()
	}
	keepGoCache(t)
	logPath := filepath.Join(home, ".local", "state", "spotter-sh", "silent.jsonl")
	t.Setenv("HOME", home)
	t.Setenv("SPOTTER_SH_SILENT_LOG", logPath)
	return logPath
}

func keepGoCache(t *testing.T) {
	t.Helper()
	if cacheHome == "" {
		return
	}
	if os.Getenv("GOCACHE") == "" {
		t.Setenv("GOCACHE", filepath.Join(cacheHome, ".cache", "go-build"))
	}
	if os.Getenv("GOMODCACHE") == "" {
		t.Setenv("GOMODCACHE", filepath.Join(cacheHome, "go", "pkg", "mod"))
	}
	if os.Getenv("GOPATH") == "" {
		t.Setenv("GOPATH", filepath.Join(cacheHome, "go"))
	}
}
