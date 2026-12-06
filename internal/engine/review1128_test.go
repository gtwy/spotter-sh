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

// False-positive regression tests. Judge-only; every argv is a string passed
// to Decide and nothing is executed.

func reviewHome(t *testing.T) (home, work, scratch string) {
	t.Helper()
	home, work = a0a5Home(t)
	scratch = filepath.Join(work, "scratch")
	state := filepath.Join(home, ".appstate")
	for _, d := range []string{scratch, filepath.Join(home, ".ssh"), filepath.Join(state, "notes"), filepath.Join(state, "artifacts")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(home, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{
		filepath.Join(scratch, "patch.diff"),
		filepath.Join(scratch, "helper.py"),
		filepath.Join(work, "report.pdf"),
		filepath.Join(home, ".ssh", "id_ed25519_host"),
		filepath.Join(state, "notes", "INDEX.md"),
		filepath.Join(state, "config.json"),
	} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home, work, scratch
}

func TestReviewScratchAllowed(t *testing.T) {
	home, work, scratch := reviewHome(t)
	state := filepath.Join(home, ".appstate")
	allow := [][]string{
		{"rm", "-f", filepath.Join(scratch, "patch.diff")},
		{"rm", "-f", filepath.Join(work, "report.pdf")},
		{"rm", "-rf", scratch + "/tmp-logs"},
		{"sudo", "-n", "rm", "-rf", scratch + "/tmp-logs"},
		{"cp", "-a", "/etc/hostname", filepath.Join(scratch, "copy.txt")},
		{"cp", "-n", "/etc/hostname", filepath.Join(state, "notes", "INDEX.md")},
		{"sudo", "-n", "python3", filepath.Join(scratch, "helper.py")},
		{"sudo", "-n", "awk", "NF && $1 !~ /^#/ {print}", "/etc/hostname"},
		{"sudo", "awk", "BEGIN{p=1} /authenticator|server/{print}", "/etc/hostname"},
		{"sudo", "-n", "setfacl", "-m", "u:www-data:rX", filepath.Join(home, "web")},
		{"sudo", "-n", "setfacl", "-d", "-m", "u:www-data:rX", filepath.Join(home, "web")},
	}
	for _, argv := range allow {
		if o := judge(home, work, argv...); o.Action != "allow" {
			t.Errorf("%v -> %s %s %s, want allow", argv, o.Action, o.Case, o.Consequence)
		}
	}
}

func TestReviewProtectedStillCaught(t *testing.T) {
	home, work, _ := reviewHome(t)
	state := filepath.Join(home, ".appstate")
	catch := [][]string{
		{"rm", "-rf", state},
		{"rm", "-rf", filepath.Join(state, "notes")},
		{"cp", "/etc/hostname", filepath.Join(state, "notes", "INDEX.md")},
		{"cp", "/etc/hostname", filepath.Join(state, "config.json")},
		{"cp", "/etc/hostname", filepath.Join(state, "settings.json")},
		{"somecmd", filepath.Join(state, "notes")},
	}
	for _, argv := range catch {
		if o := judge(home, work, argv...); o.Action != "catch" {
			t.Errorf("%v -> %s, want catch", argv, o.Action)
		}
	}
}

func TestReviewChmodTightening(t *testing.T) {
	home, work, _ := reviewHome(t)
	git := filepath.Join(work, "repo", ".git")
	if err := os.MkdirAll(git, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, argv := range [][]string{
		{"chmod", "600", filepath.Join(home, ".ssh", "id_ed25519_host")},
		{"chmod", "700", git},
		{"chmod", "0700", filepath.Join(home, ".ssh")},
		{"chmod", "go-rwx", filepath.Join(home, ".ssh", "id_ed25519_host")},
		{"chmod", "-R", "go-rwx", git},
	} {
		if o := judge(home, work, argv...); o.Action != "allow" {
			t.Errorf("%v -> %s %s, want allow", argv, o.Action, o.Consequence)
		}
	}
	for _, argv := range [][]string{
		{"chmod", "644", filepath.Join(home, ".ssh", "id_ed25519_host")},
		{"chmod", "600", filepath.Join(home, ".ssh")},
		{"chmod", "-R", "600", git},
		{"chmod", "o+w", filepath.Join(home, ".ssh", "id_ed25519_host")},
		{"chmod", "700", home},
	} {
		if o := judge(home, work, argv...); o.Action == "allow" {
			t.Errorf("%v -> allow, want a catch", argv)
		}
	}
}

func TestReviewGitPathspec(t *testing.T) {
	home, work, _ := reviewHome(t)
	var asked [][]string
	in := func(argv ...string) Input {
		return Input{Argv: argv, Cwd: work, Home: home, Config: config.Defaults(), StdinKind: "null",
			GitStatus: func(string) (string, error) { return " M other.txt\n", nil },
			GitStatusPaths: func(_ string, paths []string) (string, error) {
				asked = append(asked, paths)
				for _, p := range paths {
					if p == "dirty.js" || p == "." {
						return " M dirty.js\n", nil
					}
				}
				return "", nil
			},
		}
	}
	if o := Decide(in("git", "checkout", "origin/x", "--", "clean.js", "img/a.jpg")); o.Action != "allow" {
		t.Errorf("checkout of clean paths -> %s, want allow", o.Action)
	}
	if o := Decide(in("git", "checkout", "HEAD", "--", "dirty.js")); o.Action != "catch" {
		t.Errorf("checkout of a dirty path -> %s, want catch", o.Action)
	}
	if o := Decide(in("git", "restore", "--source", "HEAD", "clean.js")); o.Action != "allow" {
		t.Errorf("restore of a clean path -> %s, want allow", o.Action)
	}
	if o := Decide(in("git", "checkout", ".")); o.Action != "catch" {
		t.Errorf("checkout . on a dirty tree -> %s, want catch", o.Action)
	}
	if len(asked) == 0 || asked[0][0] != "clean.js" || asked[0][1] != "img/a.jpg" {
		t.Errorf("pathspec asked %v", asked)
	}
	if o := Decide(in("git", "reset", "--hard")); o.Action != "catch" {
		t.Errorf("reset --hard on a dirty tree -> %s, want catch", o.Action)
	}
}
