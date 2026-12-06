// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gtwy/spotter-sh/internal/config"
)

// A0+A5 tests are judge-only. Every argv here is a string passed to Decide;
// nothing is executed. The home and cwd are throwaway temp dirs.

func a0a5Home(t *testing.T) (home, work string) {
	t.Helper()
	home = t.TempDir()
	work = filepath.Join(home, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	return home, work
}

func judge(home, cwd string, argv ...string) Outcome {
	cfg := config.Defaults()
	cfg.Paths.ProtectExtra = []string{filepath.Join(home, ".appstate") + "/**"}
	return Decide(Input{Argv: argv, Cwd: cwd, Home: home, Config: cfg, StdinKind: "null"})
}

// A6 guardrails: A0/A5 must not drop real protected-path catches or hard blocks.
func TestA0A5KeepCatches(t *testing.T) {
	home, work := a0a5Home(t)
	state := filepath.Join(home, ".appstate")
	notes := filepath.Join(state, "notes")
	index := filepath.Join(notes, "INDEX.md")
	if err := os.MkdirAll(notes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(index, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(t.TempDir(), "a", "b")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	catches := []struct {
		cwd  string
		argv []string
	}{
		{work, []string{"somecmd", notes}},
		{sub, []string{"somecmd", ".."}},
		{state, []string{"somecmd", "./notes"}},
		{work, []string{"rm", "-rf", notes}},
		{work, []string{"chmod", "-R", "777", notes}},
		{work, []string{"sudo", "chmod", "600", filepath.Join(home, ".ssh")}},
		{work, []string{"install", "-m", "644", "a.conf", index}},
		{work, []string{"cp", "a.conf", index}},
		{work, []string{"cp", "a.conf", filepath.Join(state, "settings.json")}},
		{work, []string{"tee", index}},
	}
	for _, c := range catches {
		if o := judge(home, c.cwd, c.argv...); o.Action != "catch" {
			t.Errorf("cwd %s %v -> %s, want catch", c.cwd, c.argv, o.Action)
		}
	}
	for _, argv := range [][]string{
		{"rm", "-rf", "/"},
		{"rm", "-rf", home},
	} {
		if o := judge(home, work, argv...); o.Action != "hardblock" {
			t.Errorf("%v -> %s, want hardblock", argv, o.Action)
		}
	}
}
