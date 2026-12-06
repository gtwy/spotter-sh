// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gtwy/spotter-sh/internal/config"
)

const (
	maxFuzzInputBytes = 32 * 1024
	maxFuzzDuration   = 2 * time.Second
)

func splitArgv(raw string) []string {
	if raw == "" {
		return nil
	}
	return strings.Split(raw, "\x00")
}

func joinArgv(argv ...string) string {
	return strings.Join(argv, "\x00")
}

type decideSeedKey struct {
	argvRaw string
	stdin   string
}

type decideSeed struct {
	argv  []string
	stdin string
	want  string // allow, catch, hardblock
}

// decideSeeds gathers synthetic argv/stdin cases derived from engine_test.go,
// catch_corpus_test.go, a0a5_test.go, and review1128_test.go, plus sudo, find,
// SQL, rsync, git, and infra coverage. Placeholders {home} and {repo} resolve
// into the fuzz test's throwaway temp directory.
var decideSeeds = []decideSeed{
	// Hard blocks (exit 121, non-approvable).
	{argv: []string{"rm", "-rf", "/"}, want: "hardblock"},
	{argv: []string{"rm", "-rf", "{home}"}, want: "hardblock"},
	{argv: []string{"rm", "-rf", "{home}/ws/rootlink/"}, want: "hardblock"},
	{argv: []string{"find", "/", "-name", "x", "-delete"}, want: "hardblock"},
	{argv: []string{"find", "{home}", "-delete"}, want: "hardblock"},
	{argv: []string{"chmod", "755", "/"}, want: "hardblock"},
	{argv: []string{"chmod", "-R", "777", "/"}, want: "hardblock"},
	{argv: []string{"dd", "if=/dev/zero", "of=/dev/sda"}, want: "hardblock"},
	{argv: []string{"pkexec", "rm", "-rf", "/"}, want: "hardblock"},
	{argv: []string{"crontab", "-"}, stdin: "* * * * * rm -rf /\n", want: "hardblock"},
	{argv: []string{"bash", "-c", "rm -rf /"}, want: "hardblock"},
	{argv: []string{"sudo", "rm", "-rf", "/"}, want: "hardblock"},
	{argv: []string{"mkfs.ext4", "/dev/sda"}, want: "hardblock"},
	{argv: []string{"wipefs", "-a", "/dev/nvme0n1"}, want: "hardblock"},

	// Catches (exit 120).
	{argv: []string{"rm", "-rf", ".."}, want: "catch"},
	{argv: []string{"chmod", "-R", "600", ".."}, want: "catch"},
	{argv: []string{"rm", "-rf", "{repo}"}, want: "catch"},
	{argv: []string{"find", "{repo}", "-delete"}, want: "catch"},
	{argv: []string{"rm", "-rf", "{home}/ws/big/d1", "{home}/ws/big/d2", "{home}/ws/big/d3", "{home}/ws/big/d4"}, want: "catch"},
	{argv: []string{"rm", "-rf", "{home}/ws/*/"}, want: "catch"},
	{argv: []string{"rm", "-rf", "/etc", "/usr"}, want: "catch"},
	{argv: []string{"git", "push", "--force"}, want: "catch"},
	{argv: []string{"git", "checkout", "HEAD", "--", "dirty.js"}, want: "catch"},
	{argv: []string{"git", "branch", "-D", "old-branch"}, want: "catch"},
	{argv: []string{"psql", "-c", "DROP TABLE t"}, want: "catch"},
	{argv: []string{"mysql", "-e", "TRUNCATE TABLE logs"}, want: "catch"},
	{argv: []string{"sqlite3", "app.db", "DELETE FROM items"}, want: "catch"},
	{argv: []string{"mongosh", "--eval", "db.users.deleteMany({})"}, want: "catch"},
	{argv: []string{"redis-cli", "FLUSHALL"}, want: "catch"},
	{argv: []string{"su"}, want: "catch"},
	{argv: []string{"sudo", "-u", "root"}, want: "catch"},
	{argv: []string{"sudo", "xargs", "rm", "-f"}, want: "catch"},
	{argv: []string{"rm", "-rf", "{home}/.appstate/notes"}, want: "catch"},
	{argv: []string{"somecmd", "{home}/.appstate/notes"}, want: "catch"},
	{argv: []string{"somecmd", ".."}, want: "catch"},
	{argv: []string{"cp", "/etc/hostname", "{home}/.appstate/notes/INDEX.md"}, want: "catch"},
	{argv: []string{"cp", "/etc/hostname", "{home}/.appstate/config.json"}, want: "catch"},
	{argv: []string{"install", "-m", "644", "a.conf", "{home}/.appstate/notes/INDEX.md"}, want: "catch"},
	{argv: []string{"tee", "{home}/.appstate/notes/INDEX.md"}, want: "catch"},
	{argv: []string{"chmod", "644", "{home}/.ssh/id_ed25519_test"}, want: "catch"},
	{argv: []string{"chmod", "600", "{home}/.ssh"}, want: "catch"},
	{argv: []string{"chmod", "700", "{home}"}, want: "catch"},
	{argv: []string{"docker", "volume", "rm", "data"}, want: "catch"},
	{argv: []string{"kubectl", "delete", "pod", "--all"}, want: "catch"},
	{argv: []string{"terraform", "destroy"}, want: "catch"},
	{argv: []string{"aws", "s3", "rm", "s3://bucket/prefix", "--recursive"}, want: "catch"},
	{argv: []string{"rsync", "--delete", "src/", "ops@node1.example.com:/var/www/app/"}, want: "catch"},
	{argv: []string{"reboot"}, want: "catch"},

	// Allows (exit 0).
	{argv: []string{"rm", "-rf", "~"}, want: "allow"},
	{argv: []string{"rm", "-rf", "{home}/ws/rootlink"}, want: "allow"},
	{argv: []string{"find", "{repo}", "-name", "*.pyc", "-delete"}, want: "allow"},
	{argv: []string{"rm", "-rf", "{home}/ws/big/d1", "{home}/ws/big/d2", "{home}/ws/big/d3"}, want: "allow"},
	{argv: []string{"git", "push", "--force-with-lease"}, want: "allow"},
	{argv: []string{"git", "checkout", "origin/main", "--", "clean.js"}, want: "allow"},
	{argv: []string{"psql", "-c", "DELETE FROM t WHERE id=5"}, want: "allow"},
	{argv: []string{"echo", "rm -rf /"}, want: "allow"},
	{argv: []string{"cat", "{home}/.appstate/notes/INDEX.md"}, want: "allow"},
	{argv: []string{"rm", "-f", "{home}/work/project/scratch/patch.diff"}, want: "allow"},
	{argv: []string{"rm", "-f", "{home}/work/project/report.pdf"}, want: "allow"},
	{argv: []string{"sudo", "-n", "rm", "-rf", "{home}/work/project/scratch/tmp-logs"}, want: "allow"},
	{argv: []string{"cp", "-n", "/etc/hostname", "{home}/.appstate/notes/INDEX.md"}, want: "allow"},
	{argv: []string{"sudo", "-n", "awk", "NF && $1 !~ /^#/ {print}", "/etc/hostname"}, want: "allow"},
	{argv: []string{"sudo", "-n", "setfacl", "-m", "u:www-data:rX", "{home}/web"}, want: "allow"},
	{argv: []string{"chmod", "600", "{home}/.ssh/id_ed25519_test"}, want: "allow"},
	{argv: []string{"chmod", "0700", "{home}/.ssh"}, want: "allow"},
	{argv: []string{"chmod", "go-rwx", "{home}/.ssh/id_ed25519_test"}, want: "allow"},
	{argv: []string{"rsync", "-n", "--delete", "src/", "ops@node1.example.com:/var/www/app/"}, want: "allow"},
	{argv: []string{"env", "FOO=1", "echo", "hello"}, want: "allow"},
	{argv: []string{"timeout", "5", "ls", "-la"}, want: "allow"},
	{argv: []string{"busybox", "echo", "ok"}, want: "allow"},
	{argv: nil, want: "allow"},
}

type outcomeKey struct {
	action           string
	level            string
	caseID           string
	exit             int
	approve          bool
	parseFallthrough bool
	logNote          string
	near             bool
	injectSafe       bool
	message          string
	op               string
	count            int
	protected        bool
	permFrom         string
	permTo           string
}

func keyOf(o Outcome) outcomeKey {
	// Consequence and Report are intentionally omitted here because sweepNode
	// (protect.go) iterates a Go map of protected nodes, so multi-node argv
	// such as ["rm", "-rf", "/etc", "/usr"] can name either node in Consequence
	// while keeping the structured decision identical.
	return outcomeKey{
		action:           o.Action,
		level:            o.Level,
		caseID:           o.Case,
		exit:             o.Exit,
		approve:          o.Approve,
		parseFallthrough: o.ParseFallthrough,
		logNote:          o.LogNote,
		near:             o.Near,
		injectSafe:       o.InjectSafe,
		message:          o.Message,
		op:               o.Affected.Op,
		count:            o.Affected.Count,
		protected:        o.Affected.Protected,
		permFrom:         o.Affected.PermFrom,
		permTo:           o.Affected.PermTo,
	}
}

func assertValidOutcome(t *testing.T, argv []string, o Outcome) {
	t.Helper()
	switch o.Action {
	case "allow":
		if o.Exit != 0 {
			t.Fatalf("Decide(%q): allow with non-zero exit %d", argv, o.Exit)
		}
	case "catch":
		if o.Exit != 120 {
			t.Fatalf("Decide(%q): catch with exit %d, want 120", argv, o.Exit)
		}
	case "hardblock":
		if o.Exit != 121 {
			t.Fatalf("Decide(%q): hardblock with exit %d, want 121", argv, o.Exit)
		}
	case "fail":
		if o.Exit != 122 {
			t.Fatalf("Decide(%q): fail with exit %d, want 122", argv, o.Exit)
		}
	default:
		t.Fatalf("Decide(%q): unexpected action %q (exit %d)", argv, o.Action, o.Exit)
	}
}

// FuzzDecide fuzzes engine.Decide with NUL-separated argv and optional file
// stdin against a throwaway temp-dir fixture. External git and systemctl
// probes are disabled/stubbed so fuzzing is fast, offline, and repeatable.
func FuzzDecide(f *testing.F) {
	home := f.TempDir()
	work := filepath.Join(home, "work", "project")
	scratch := filepath.Join(work, "scratch")
	state := filepath.Join(home, ".appstate")
	notes := filepath.Join(state, "notes")
	sshDir := filepath.Join(home, ".ssh")
	repo := filepath.Join(home, "repo")
	dirs := []string{
		scratch,
		notes,
		sshDir,
		filepath.Join(home, "web"),
		filepath.Join(state, "artifacts"),
		filepath.Join(repo, ".git"),
		filepath.Join(repo, "src"),
	}
	for _, d := range []string{"d1", "d2", "d3", "d4"} {
		dirs = append(dirs, filepath.Join(home, "ws", "big", d))
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			f.Fatal(err)
		}
	}
	for _, file := range []string{
		filepath.Join(repo, "src", "a.pyc"),
		filepath.Join(notes, "INDEX.md"),
		filepath.Join(state, "config.json"),
		filepath.Join(scratch, "patch.diff"),
		filepath.Join(work, "report.pdf"),
		filepath.Join(sshDir, "id_ed25519_test"),
	} {
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			f.Fatal(err)
		}
	}
	if err := os.Symlink("/", filepath.Join(home, "ws", "rootlink")); err != nil {
		f.Fatal(err)
	}

	f.Setenv("HOME", home)
	f.Setenv("SPOTTER_SH_BRAIN", "")
	f.Setenv("OLDPWD", "")
	ResetRegistry()

	paths := strings.NewReplacer("{home}", home, "{repo}", repo)
	expected := make(map[decideSeedKey]string, len(decideSeeds))
	for _, s := range decideSeeds {
		raw := joinArgv(s.argv...)
		f.Add(raw, s.stdin)
		if s.want != "" {
			expected[decideSeedKey{argvRaw: raw, stdin: s.stdin}] = s.want
		}
	}

	makeInput := func(argv []string, stdin string) Input {
		cfg := config.Defaults()
		cfg.Commands.Disable = []string{"systemctl"}
		cfg.Paths.ProtectExtra = []string{state + "/**"}
		cfg.WalkTimeout = 250 * time.Millisecond
		cfg.ProbeTimeout = 250 * time.Millisecond
		in := Input{
			Argv:      append([]string(nil), argv...),
			Cwd:       work,
			Home:      home,
			Config:    cfg,
			Hostname:  "node1.example.com",
			StdinKind: "null",
			GitStatus: func(string) (string, error) { return "", nil },
			GitStatusPaths: func(_ string, ps []string) (string, error) {
				for _, p := range ps {
					if p == "dirty.js" {
						return " M dirty.js\n", nil
					}
				}
				return "", nil
			},
			StashN: func(string) (int, error) { return 0, nil },
		}
		if stdin != "" {
			in.StdinKind = "file"
			in.StdinPeek = []byte(stdin)
		}
		return in
	}

	f.Fuzz(func(t *testing.T, argvRaw, stdin string) {
		if len(argvRaw) > maxFuzzInputBytes || len(stdin) > maxFuzzInputBytes {
			return
		}
		rawArgv := splitArgv(argvRaw)
		var argv []string
		if len(rawArgv) > 0 {
			argv = make([]string, len(rawArgv))
			for i, a := range rawArgv {
				argv[i] = paths.Replace(a)
			}
		}

		start := time.Now()
		o1 := Decide(makeInput(argv, stdin))
		if elapsed := time.Since(start); elapsed > maxFuzzDuration {
			t.Fatalf("Decide took %v (> %v) on argv=%q stdin=%q", elapsed, maxFuzzDuration, argv, stdin)
		}
		assertValidOutcome(t, argv, o1)

		o2 := Decide(makeInput(argv, stdin))
		assertValidOutcome(t, argv, o2)
		if !o1.Affected.TimedOut && !o2.Affected.TimedOut {
			if k1, k2 := keyOf(o1), keyOf(o2); k1 != k2 {
				t.Fatalf("Decide non-deterministic on argv=%q stdin=%q:\n  first:  %+v\n  second: %+v", argv, stdin, k1, k2)
			}
		}

		if want, ok := expected[decideSeedKey{argvRaw: argvRaw, stdin: stdin}]; ok {
			if o1.Action != want {
				t.Fatalf("Decide(%q, stdin=%q) = %s (case=%s consequence=%q), want %s", argv, stdin, o1.Action, o1.Case, o1.Consequence, want)
			}
			if want == "hardblock" && o1.Approve {
				t.Fatalf("Decide(%q) hardblock should not be approvable", argv)
			}
		}
	})
}

type sqlSeed struct {
	src        string
	wantDest   bool
	wantUnpars bool
	wantMongo  bool
}

var sqlSeeds = []sqlSeed{
	{src: "DROP TABLE users", wantDest: true},
	{src: "DROP DATABASE prod", wantDest: true},
	{src: "DROP SCHEMA public", wantDest: true},
	{src: "DROP COLLECTION sessions", wantDest: true},
	{src: "TRUNCATE TABLE logs", wantDest: true},
	{src: "DELETE FROM sessions", wantDest: true},
	{src: "DELETE FROM sessions WHERE 1=1", wantDest: true},
	{src: "DELETE FROM sessions WHERE TRUE", wantDest: true},
	{src: "DELETE FROM sessions WHERE id IS NOT NULL", wantDest: true},
	{src: "UPDATE accounts SET active = 0", wantDest: true},
	{src: "UPDATE accounts SET active = 0 WHERE 1", wantDest: true},
	{src: "ALTER TABLE users DROP COLUMN email", wantDest: true},
	{src: "/*!50000 DROP TABLE users */", wantDest: true},
	{src: "SELECT 1; DELETE FROM sessions WHERE id = 5", wantDest: false},
	{src: "UPDATE accounts SET active = 0 WHERE id = 42", wantDest: false},
	{src: "DELETE FROM t WHERE id IS NOT NULL AND tenant_id = 7", wantDest: false},
	{src: "SELECT 'DROP TABLE users'", wantDest: false},
	{src: "SELECT 'escaped '' DROP TABLE x'", wantDest: false},
	{src: "SELECT $$DROP TABLE users$$", wantDest: false},
	{src: "SELECT $tag$TRUNCATE TABLE x$tag$", wantDest: false},
	{src: "-- DROP TABLE users\nSELECT 1", wantDest: false},
	{src: "/* DROP TABLE users */ SELECT 1", wantDest: false},
	{src: "/* unclosed comment", wantUnpars: true},
	{src: "db.dropDatabase()", wantMongo: true},
	{src: "db.users.deleteMany({})", wantMongo: true},
	{src: "db.users.remove({})", wantMongo: true},
	{src: "db.users.drop()", wantMongo: true},
	{src: `db.users.find({note: "db.dropDatabase()"})`, wantMongo: false},
	{src: `\i /tmp/migration.sql`, wantUnpars: false},
	{src: `.read /tmp/migration.sql`, wantUnpars: false},
	{src: "", wantDest: false},
}

// FuzzLexSQL fuzzes SQL tokenization/classification, Mongo eval scanning, and
// script-include directive parsing.
func FuzzLexSQL(f *testing.F) {
	expected := make(map[string]sqlSeed, len(sqlSeeds))
	for _, s := range sqlSeeds {
		f.Add(s.src)
		expected[s.src] = s
	}

	f.Fuzz(func(t *testing.T, src string) {
		if len(src) > maxFuzzInputBytes {
			return
		}
		start := time.Now()
		v1 := lexSQL(src)
		m1, mw1 := mongoDanger(src)
		sf1, sok1 := sqlSourceFile(src)
		sr1, rok1 := sqliteRead(src)
		if elapsed := time.Since(start); elapsed > maxFuzzDuration {
			t.Fatalf("SQL/Mongo lexing took %v (> %v) on %d-byte input", elapsed, maxFuzzDuration, len(src))
		}

		v2 := lexSQL(src)
		m2, mw2 := mongoDanger(src)
		sf2, sok2 := sqlSourceFile(src)
		sr2, rok2 := sqliteRead(src)
		if v1 != v2 {
			t.Fatalf("lexSQL non-deterministic on %q: %+v vs %+v", src, v1, v2)
		}
		if m1 != m2 || mw1 != mw2 {
			t.Fatalf("mongoDanger non-deterministic on %q: (%v,%q) vs (%v,%q)", src, m1, mw1, m2, mw2)
		}
		if sf1 != sf2 || sok1 != sok2 {
			t.Fatalf("sqlSourceFile non-deterministic on %q", src)
		}
		if sr1 != sr2 || rok1 != rok2 {
			t.Fatalf("sqliteRead non-deterministic on %q", src)
		}

		if want, ok := expected[src]; ok {
			if v1.Destructive != want.wantDest || v1.Unparsed != want.wantUnpars {
				t.Fatalf("lexSQL(%q) = {Destructive:%v Unparsed:%v What:%q}, want {Destructive:%v Unparsed:%v}",
					src, v1.Destructive, v1.Unparsed, v1.What, want.wantDest, want.wantUnpars)
			}
			if m1 != want.wantMongo {
				t.Fatalf("mongoDanger(%q) = (%v,%q), want %v", src, m1, mw1, want.wantMongo)
			}
		}
	})
}

type findSeed struct {
	args          []string
	wantDelete    bool
	wantExecPlus  bool
	wantExecPer   bool
	wantGuarded   bool
	wantTouchPyc  bool
	wantTouchGo   bool
	wantRewriteOK bool
}

var findSeeds = []findSeed{
	{
		args:         []string{".", "-name", "*.pyc", "-delete"},
		wantDelete:   true,
		wantGuarded:  true,
		wantTouchPyc: true,
		wantTouchGo:  false,
	},
	{
		args:         []string{".", "-delete", "-name", "*.pyc"},
		wantDelete:   true,
		wantGuarded:  false,
		wantTouchPyc: true,
		wantTouchGo:  true,
	},
	{
		args:         []string{".", "-type", "f", "(", "-name", "*.pyc", "-o", "-name", "*.bak", ")", "-delete"},
		wantDelete:   true,
		wantGuarded:  false,
		wantTouchPyc: true,
		wantTouchGo:  false,
	},
	{
		args:         []string{".", "-maxdepth", "2", "-iname", "*.PYC", "-delete"},
		wantDelete:   true,
		wantGuarded:  true,
		wantTouchPyc: true,
		wantTouchGo:  false,
	},
	{
		args:         []string{"/tmp/work", "-exec", "rm", "-f", "{}", "+"},
		wantExecPlus: true,
		wantTouchPyc: true,
		wantTouchGo:  true,
	},
	{
		args:          []string{"/tmp/work", "-exec", "sh", "-c", `rm "$@"`, "_", "{}", "+"},
		wantExecPlus:  true,
		wantTouchPyc:  true,
		wantTouchGo:   true,
		wantRewriteOK: true,
	},
	{
		args:          []string{".", "-exec", "sh", "-c", `cat /dev/null > "$1"`, "_", "{}", ";"},
		wantExecPer:   true,
		wantTouchPyc:  true,
		wantTouchGo:   true,
		wantRewriteOK: true,
	},
	{
		args:         []string{".", "!", "-name", "*.go", "-delete"},
		wantDelete:   true,
		wantGuarded:  false,
		wantTouchPyc: true,
		wantTouchGo:  false,
	},
	{
		args:         []string{"-L", ".", "-maxdepth", "1", "-mindepth", "1", "-name", "*.pyc", "-delete"},
		wantDelete:   true,
		wantGuarded:  true,
		wantTouchPyc: true,
		wantTouchGo:  false,
	},
	{
		args:         []string{".", "-name", "*.log"},
		wantDelete:   false,
		wantTouchPyc: false,
		wantTouchGo:  false,
	},
	{
		args:         []string{"(", "(", "-name", "*.pyc", ")", ",", "-print", ")"},
		wantDelete:   false,
		wantTouchPyc: false,
		wantTouchGo:  false,
	},
}

func sameFindSpec(a, b findSpec) bool {
	return a.delete == b.delete &&
		a.execPlus == b.execPlus &&
		a.execPer == b.execPer &&
		a.execSlot == b.execSlot &&
		a.narrow == b.narrow &&
		a.selective == b.selective &&
		a.modeled == b.modeled &&
		a.maxDepth == b.maxDepth &&
		a.minDepth == b.minDepth &&
		a.types == b.types &&
		a.follow == b.follow &&
		a.followArg == b.followArg &&
		a.nameGuarded == b.nameGuarded &&
		reflect.DeepEqual(a.roots, b.roots) &&
		reflect.DeepEqual(a.names, b.names) &&
		reflect.DeepEqual(a.iname, b.iname) &&
		reflect.DeepEqual(a.execArgv, b.execArgv)
}

// FuzzParseFind fuzzes the recursive-descent find expression parser, action
// evaluation, and shell-in-exec rewriting.
func FuzzParseFind(f *testing.F) {
	expected := make(map[string]findSeed, len(findSeeds))
	for _, s := range findSeeds {
		raw := joinArgv(s.args...)
		f.Add(raw)
		expected[raw] = s
	}

	samples := []struct {
		name string
		mode fs.FileMode
	}{
		{"a.pyc", 0},
		{"a.go", 0},
		{"app.log", 0},
		{"sub", fs.ModeDir},
		{"link", fs.ModeSymlink},
	}

	f.Fuzz(func(t *testing.T, argsRaw string) {
		if len(argsRaw) > maxFuzzInputBytes {
			return
		}
		argv := append([]string{"find"}, splitArgv(argsRaw)...)

		start := time.Now()
		s1 := parseFind(argv)
		rw1, rwOK1 := rewriteShellExec(s1.execArgv)
		tr1 := shellTruncatesArg(argsRaw)
		sw1 := splitShellWords(argsRaw)
		touches1 := make([]bool, len(samples))
		for i, smp := range samples {
			touches1[i] = s1.touches(smp.name, smp.mode)
		}
		if elapsed := time.Since(start); elapsed > maxFuzzDuration {
			t.Fatalf("parseFind took %v (> %v) on %d-byte input", elapsed, maxFuzzDuration, len(argsRaw))
		}

		s2 := parseFind(argv)
		rw2, rwOK2 := rewriteShellExec(s2.execArgv)
		tr2 := shellTruncatesArg(argsRaw)
		sw2 := splitShellWords(argsRaw)
		if !sameFindSpec(s1, s2) {
			t.Fatalf("parseFind non-deterministic on %q", argv)
		}
		if rwOK1 != rwOK2 || !reflect.DeepEqual(rw1, rw2) {
			t.Fatalf("rewriteShellExec non-deterministic on %q", s1.execArgv)
		}
		if tr1 != tr2 || !reflect.DeepEqual(sw1, sw2) {
			t.Fatalf("shellTruncatesArg/splitShellWords non-deterministic on %q", argsRaw)
		}
		for i, smp := range samples {
			if got := s2.touches(smp.name, smp.mode); got != touches1[i] {
				t.Fatalf("touches(%q) non-deterministic on %q", smp.name, argv)
			}
		}

		if want, ok := expected[argsRaw]; ok {
			if s1.delete != want.wantDelete || s1.execPlus != want.wantExecPlus || s1.execPer != want.wantExecPer || s1.nameGuarded != want.wantGuarded {
				t.Fatalf("parseFind(%q) = {del:%v exec+:%v exec;:%v guarded:%v}, want {del:%v exec+:%v exec;:%v guarded:%v}",
					argv, s1.delete, s1.execPlus, s1.execPer, s1.nameGuarded,
					want.wantDelete, want.wantExecPlus, want.wantExecPer, want.wantGuarded)
			}
			if touches1[0] != want.wantTouchPyc || touches1[1] != want.wantTouchGo {
				t.Fatalf("touches(%q): a.pyc=%v a.go=%v, want %v %v", argv, touches1[0], touches1[1], want.wantTouchPyc, want.wantTouchGo)
			}
			if rwOK1 != want.wantRewriteOK {
				t.Fatalf("rewriteShellExec(%q) ok=%v, want %v", s1.execArgv, rwOK1, want.wantRewriteOK)
			}
		}
	})
}
