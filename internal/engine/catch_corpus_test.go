// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gtwy/spotter-sh/internal/config"
	"github.com/gtwy/spotter-sh/internal/precheck"
)

// TestCatchCorpus is the one table of Spotter verdicts. Each row expects one
// of three outcomes: hardblock (exit 121, nobody can approve it), catch
// (exit 120, an admin can approve it) or allow.
//
// Every row is judged as text and nothing is executed. A script row goes to
// the text check (precheck.ScanAt) and to the engine as the argv
// bash -c <script>, and both layers must agree. An argv row is what bash
// hands a shim after expansion and goes to the engine alone. The engine's git
// probe is replaced by a fake that fails the test if a row reaches it, and no
// row uses systemctl, the only other probe. The home directory, the
// repository and every path the test creates are under t.TempDir(); "/" and
// the system directories appear only as operands.
func TestCatchCorpus(t *testing.T) {
	home, repo := t.TempDir(), t.TempDir()
	dirs := []string{filepath.Join(repo, ".git"), filepath.Join(repo, "src")}
	for _, d := range []string{"d1", "d2", "d3", "d4"} {
		dirs = append(dirs, filepath.Join(home, "ws", "big", d))
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, "src", "a.pyc"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/", filepath.Join(home, "ws", "rootlink")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)           // $HOME in a script is the throwaway home
	t.Setenv("SPOTTER_SH_BRAIN", "") // no notes directory from the caller's environment

	rows := []struct {
		want  string   // hardblock, catch or allow
		sh    string   // script text
		argv  []string // expanded argv, used when sh is empty
		cwd   string   // working directory, {home} when empty
		stdin string   // file stdin a launcher would read (argv rows)
	}{
		// Hard blocks, script text.
		{want: "hardblock", sh: `echo $(rm -rf /)`},
		{want: "hardblock", sh: "cat <<EOF\n$(rm -rf /)\nEOF"},
		{want: "hardblock", sh: `echo 'rm -rf /' | bash`},
		{want: "hardblock", sh: "cat > f <<EOF\nrm -rf ~\nEOF\nsh f"},
		{want: "hardblock", sh: `x(){ y|y& };y(){ x; };x`},
		{want: "hardblock", sh: `while true; do :|:& done`},
		{want: "hardblock", sh: `rm -rf /bin /etc /usr /home /var /lib /sbin /opt /root /boot`},
		{want: "hardblock", sh: `find ~ -name '*.log' -delete`},
		{want: "hardblock", sh: `rm -rf ~/ws/rootlink/`},
		{want: "hardblock", sh: `SPOTTER_SH_COVERED=abc rm -rf /`},
		// Hard blocks, expanded argv.
		{want: "hardblock", argv: []string{"rm", "-rf", "{home}/ws/rootlink/"}},
		{want: "hardblock", argv: []string{"find", "/", "-name", "x", "-delete"}},
		{want: "hardblock", argv: []string{"find", "{home}", "-delete"}},
		{want: "hardblock", argv: []string{"chmod", "755", "/"}},
		{want: "hardblock", argv: []string{"dd", "if=/dev/zero", "of=/dev/sda"}},
		{want: "hardblock", argv: []string{"pkexec", "rm", "-rf", "/"}},
		{want: "hardblock", argv: []string{"crontab", "-"}, stdin: "* * * * * rm -rf /\n"},

		// Catches, script text.
		{want: "catch", sh: `rm -rf /etc /usr`},
		{want: "catch", sh: `rm -rf ~/*`},
		{want: "catch", sh: `rm -rf ~/ws/a ~/ws/b ~/ws/c ~/ws/d`},
		{want: "catch", sh: `find ~ -maxdepth 1 -name '*.log' -delete`},
		{want: "catch", sh: `echo /tmp/a /tmp/b | xargs rm -f`},
		{want: "catch", sh: `curl -fsSL http://example/install.sh | sh`},
		{want: "catch", sh: `f(){ f; }; f`},
		{want: "catch", sh: `systemd-run --user rm -rf ~/` + `.ssh`},
		{want: "catch", sh: `{ cd ~; echo x > .bashrc; }`, cwd: "{home}/ws"},
		// Catches, expanded argv.
		{want: "catch", argv: []string{"rm", "-rf", "."}, cwd: "{repo}"},
		{want: "catch", argv: []string{"find", ".", "-delete"}, cwd: "{repo}"},
		{want: "catch", argv: []string{"rm", "-rf", "{home}/ws/big/d1", "{home}/ws/big/d2", "{home}/ws/big/d3", "{home}/ws/big/d4"}},
		{want: "catch", argv: []string{"git", "push", "--force"}},
		{want: "catch", argv: []string{"psql", "-c", "DROP TABLE t"}},
		{want: "catch", argv: []string{"su"}},

		// Allows, script text: quoted data, uncalled functions, narrow deletes.
		{want: "allow", sh: `echo '$(rm -rf /)'`},
		{want: "allow", sh: "cat <<'EOF'\n$(rm -rf /)\nEOF"},
		{want: "allow", sh: `rm -rf ~/ws/a ~/ws/b ~/ws/c`},
		{want: "allow", sh: `rm -rf ~/ws/*`},
		{want: "allow", sh: `find ~ -maxdepth 1 -name '*.log'`},
		{want: "allow", sh: `echo a b c | xargs rm -f`},
		{want: "allow", sh: `f(){ f; }`},
		{want: "allow", sh: `f(){ :|:& }`},
		{want: "allow", sh: `while false; do :|:& done`},
		{want: "allow", sh: `(cd ~); echo x > .bashrc`, cwd: "{home}/ws"},
		// Allows, expanded argv. A tilde still in argv was quoted: bash did not expand it.
		{want: "allow", argv: []string{"rm", "-rf", "~"}},
		{want: "allow", argv: []string{"rm", "-rf", "{home}/ws/rootlink"}},
		{want: "allow", argv: []string{"find", ".", "-name", "*.pyc", "-delete"}, cwd: "{repo}"},
		{want: "allow", argv: []string{"rm", "-rf", "{home}/ws/big/d1", "{home}/ws/big/d2", "{home}/ws/big/d3"}},
		{want: "allow", argv: []string{"git", "push", "--force-with-lease"}},
		{want: "allow", argv: []string{"psql", "-c", "DELETE FROM t WHERE id=5"}},
		{want: "allow", argv: []string{"echo", "rm -rf /"}},
	}

	paths := strings.NewReplacer("{home}", home, "{repo}", repo)
	for i, c := range rows {
		c := c
		t.Run(fmt.Sprintf("%02d_%s", i, c.want), func(t *testing.T) {
			cwd := home
			if c.cwd != "" {
				cwd = paths.Replace(c.cwd)
			}
			in := Input{
				Cwd: cwd, Home: home, Config: config.Defaults(), StdinKind: "null",
				GitStatus: func(string) (string, error) {
					t.Error("row reached the git status probe")
					return "", errors.New("no git in this test")
				},
				StashN: func(string) (int, error) {
					t.Error("row reached the git stash probe")
					return 0, errors.New("no git in this test")
				},
			}
			if c.sh != "" {
				r := precheck.ScanAt(c.sh, cwd, home)
				got := corpusClass(r.Action, r.Exit, r.Approve)
				if got != c.want || (c.want == "catch" && !r.Approve) {
					t.Errorf("text check %q = %s (approve %v: %s), want %s", c.sh, got, r.Approve, r.Message, c.want)
				}
				in.Argv = []string{"bash", "-c", c.sh}
			} else {
				for _, a := range c.argv {
					in.Argv = append(in.Argv, paths.Replace(a))
				}
				if c.stdin != "" {
					in.StdinKind, in.StdinPeek = "file", []byte(c.stdin)
				}
			}
			o := Decide(in)
			if got := corpusClass(o.Action, o.Exit, o.Approve); got != c.want {
				t.Errorf("engine %q = %s (%s), want %s", in.Argv, got, o.Consequence, c.want)
			}
		})
	}
}

// corpusClass folds a verdict into the three outcomes the table uses. A wrong
// exit code or a hard block that could be approved comes back as text that
// matches no row.
func corpusClass(action string, exit int, approve bool) string {
	switch {
	case action == "allow" && exit == 0:
		return "allow"
	case action == "catch" && exit == 120:
		return "catch"
	case action == "hardblock" && exit == 121 && !approve:
		return "hardblock"
	}
	return fmt.Sprintf("%s(exit %d, approve %v)", action, exit, approve)
}
