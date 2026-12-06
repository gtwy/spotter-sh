// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gtwy/spotter-sh/internal/config"
)

func baseInput(t *testing.T, home, cwd string, argv ...string) Input {
	t.Helper()
	return Input{
		Argv:      argv,
		Cwd:       cwd,
		Home:      home,
		Config:    config.Defaults(),
		StdinKind: "null",
		Hostname:  "host1.example.com",
	}
}

func TestDBClientsAndSQLLexer(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	badSQL := filepath.Join(work, "bad.sql")
	safeSQL := filepath.Join(work, "safe.sql")
	if err := os.WriteFile(badSQL, []byte("DROP TABLE users;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(safeSQL, []byte("SELECT id FROM users WHERE id = 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// psql flag forms, files, stdin modes, and source includes.
	in := baseInput(t, home, work, "psql", "-d", "app", "-U", "appuser", "--host", "192.0.2.10", "--port", "5432", "-q", "-f", badSQL)
	if o := Decide(in); o.Action != "catch" {
		t.Errorf("psql -f bad.sql = %+v, want catch", o)
	}
	if o := Decide(baseInput(t, home, work, "psql", "--file="+badSQL)); o.Action != "catch" {
		t.Errorf("psql --file=bad.sql = %+v, want catch", o)
	}
	if o := Decide(baseInput(t, home, work, "psql", "-f"+badSQL)); o.Action != "catch" {
		t.Errorf("psql -f<path> = %+v, want catch", o)
	}
	if o := Decide(baseInput(t, home, work, "psql", "-f", safeSQL)); o.Action != "allow" {
		t.Errorf("psql -f safe.sql = %+v, want allow", o)
	}
	if o := Decide(baseInput(t, home, work, "psql", "-f", filepath.Join(work, "missing.sql"))); o.Action != "allow" || o.LogNote != "sql_unparsed" {
		t.Errorf("psql -f missing = %+v, want allow/sql_unparsed", o)
	}
	inDash := baseInput(t, home, work, "psql", "-f", "-")
	inDash.StdinKind = "file"
	inDash.StdinPeek = []byte("TRUNCATE TABLE audit;")
	if o := Decide(inDash); o.Action != "catch" {
		t.Errorf("psql -f - destructive = %+v, want catch", o)
	}
	if o := Decide(baseInput(t, home, work, "psql", "--command=DELETE FROM t", "--", "app")); o.Action != "catch" {
		t.Errorf("psql --command= = %+v, want catch", o)
	}
	if o := Decide(baseInput(t, home, work, "psql", "-cDROP TABLE t")); o.Action != "catch" {
		t.Errorf("psql clustered -c = %+v, want catch", o)
	}

	// Source / include directives inside SQL statements.
	for _, stmt := range []string{
		"source " + badSQL,
		`\. ` + badSQL,
		`\i ` + badSQL,
		`\ir ` + badSQL,
		`\include ` + badSQL,
		`\include_relative ` + badSQL,
	} {
		if o := Decide(baseInput(t, home, work, "mysql", "-e", stmt)); o.Action != "catch" {
			t.Errorf("mysql -e %q = %+v, want catch", stmt, o)
		}
	}
	if _, ok := sqlSourceStmt(`\i `); ok {
		t.Error("empty include target should not match")
	}
	if _, ok := sqlSourceStmt("source a\nb"); ok {
		t.Error("multiline source target should not match")
	}

	// Other SQL clients: clickhouse-client, cockroach, mariadb.
	if o := Decide(baseInput(t, home, work, "clickhouse-client", "-q", "DROP DATABASE logs")); o.Action != "catch" {
		t.Errorf("clickhouse-client -q = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "clickhouse-client", "--query=SELECT 1")); o.Action != "allow" {
		t.Errorf("clickhouse-client safe = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "cockroach", "--execute=TRUNCATE t")); o.Action != "catch" {
		t.Errorf("cockroach --execute = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "mariadb", "-e", "SELECT 1")); o.Action != "allow" {
		t.Errorf("mariadb safe = %+v", o)
	}

	// Stdin modes for SQL clients.
	pipeIn := baseInput(t, home, work, "psql")
	pipeIn.StdinKind = "pipe"
	if o := Decide(pipeIn); o.Action != "allow" || o.LogNote != "sql_unscanned" {
		t.Errorf("psql pipe = %+v", o)
	}
	fileIn := baseInput(t, home, work, "psql")
	fileIn.StdinKind = "file"
	fileIn.StdinPeek = []byte("DROP TABLE t;")
	if o := Decide(fileIn); o.Action != "catch" {
		t.Errorf("psql file stdin destructive = %+v", o)
	}
	fileIn.StdinPeek = nil
	if o := Decide(fileIn); o.Action != "allow" {
		t.Errorf("psql empty file stdin = %+v", o)
	}
	ttyIn := baseInput(t, home, work, "psql")
	ttyIn.StdinKind = "tty"
	if o := Decide(ttyIn); o.Action != "catch" || !o.InjectSafe {
		t.Errorf("psql interactive = %+v, want catch + InjectSafe", o)
	}

	// sqlite3 variants.
	if o := Decide(baseInput(t, home, work, "sqlite3", "-cmd", "DROP TABLE t", "app.db")); o.Action != "catch" {
		t.Errorf("sqlite3 -cmd = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "sqlite3", "--cmd=DELETE FROM t", "app.db")); o.Action != "catch" {
		t.Errorf("sqlite3 --cmd= = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "sqlite3", "-cmd", ".read "+badSQL, "app.db")); o.Action != "catch" {
		t.Errorf("sqlite3 -cmd .read = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "sqlite3", "app.db", ".read "+badSQL)); o.Action != "catch" {
		t.Errorf("sqlite3 operand .read = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "sqlite3", "app.db", "/* unclosed")); o.Action != "allow" || o.LogNote != "sql_unparsed" {
		t.Errorf("sqlite3 unparsed = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "sqlite3", "app.db", "SELECT 1")); o.Action != "allow" {
		t.Errorf("sqlite3 safe = %+v", o)
	}
	sqPipe := baseInput(t, home, work, "sqlite3", "app.db")
	sqPipe.StdinKind = "pipe"
	if o := Decide(sqPipe); o.Action != "allow" || o.LogNote != "sql_unscanned" {
		t.Errorf("sqlite3 pipe = %+v", o)
	}
	sqFile := baseInput(t, home, work, "sqlite3", "app.db")
	sqFile.StdinKind = "file"
	sqFile.StdinPeek = []byte("DROP TABLE x;")
	if o := Decide(sqFile); o.Action != "catch" {
		t.Errorf("sqlite3 file stdin = %+v", o)
	}
	// null stdin on sqlite3 is EOF -> allowed.
	if o := Decide(baseInput(t, home, work, "sqlite3", "app.db")); o.Action != "allow" {
		t.Errorf("sqlite3 null stdin = %+v, want allow", o)
	}
	sqTTY := baseInput(t, home, work, "sqlite3", "app.db")
	sqTTY.StdinKind = "tty"
	if o := Decide(sqTTY); o.Action != "catch" {
		t.Errorf("sqlite3 tty = %+v, want catch", o)
	}
	sqSingleRead := baseInput(t, home, work, "sqlite3", ".read "+badSQL)
	sqSingleRead.StdinKind = "tty"
	if o := Decide(sqSingleRead); o.Action != "catch" {
		t.Errorf("sqlite3 single .read = %+v, want catch", o)
	}
	if _, ok := sqliteRead(".read"); ok {
		t.Error("empty .read should return false")
	}

	// mongosh / mongo.
	for _, ev := range []string{
		"db.dropDatabase()",
		"db.users.deleteMany({})",
		"db.users.deleteMany( {} )",
		"db.users.remove({})",
		"db.users.drop()",
	} {
		if o := Decide(baseInput(t, home, work, "mongosh", "--eval", ev)); o.Action != "catch" {
			t.Errorf("mongosh --eval %q = %+v, want catch", ev, o)
		}
	}
	for _, ev := range []string{
		"db.users.deleteMany({id: 1})",
		`print("db.dropDatabase() \"quoted\""); print('remove({}) \'ok\'')`,
	} {
		if o := Decide(baseInput(t, home, work, "mongo", "-e", ev)); o.Action != "allow" {
			t.Errorf("mongo safe -e %q = %+v, want allow", ev, o)
		}
	}
	if o := Decide(baseInput(t, home, work, "mongosh", "script.js")); o.Action != "allow" {
		t.Errorf("mongosh script file = %+v, want allow", o)
	}
	mPipe := baseInput(t, home, work, "mongosh")
	mPipe.StdinKind = "pipe"
	if o := Decide(mPipe); o.Action != "allow" || o.LogNote != "sql_unscanned" {
		t.Errorf("mongosh pipe = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "mongosh")); o.Action != "catch" {
		t.Errorf("mongosh interactive = %+v, want catch", o)
	}

	// redis-cli.
	for _, argv := range [][]string{
		{"redis-cli", "-h", "192.0.2.10", "-p", "6379", "-a", "tok", "-n", "0", "--user", "appuser", "--pass", "pw", "FLUSHDB"},
		{"redis-cli", "--", "FLUSHALL"},
		{"redis-cli", "SHUTDOWN"},
		{"redis-cli", "CONFIG", "RESETSTAT"},
		{"redis-cli", "KEYS", "*"},
		{"redis-cli"},
	} {
		if o := Decide(baseInput(t, home, work, argv...)); o.Action != "catch" {
			t.Errorf("%v = %+v, want catch", argv, o)
		}
	}
	for _, argv := range [][]string{
		{"redis-cli", "GET", "session:1"},
		{"redis-cli", "CONFIG", "GET", "*"},
		{"redis-cli", "KEYS", "user:*"},
		{"redis-cli", "--eval", "script.lua"},
	} {
		if o := Decide(baseInput(t, home, work, argv...)); o.Action != "allow" {
			t.Errorf("%v = %+v, want allow", argv, o)
		}
	}
	rPipe := baseInput(t, home, work, "redis-cli")
	rPipe.StdinKind = "pipe"
	if o := Decide(rPipe); o.Action != "allow" || o.LogNote != "sql_unscanned" {
		t.Errorf("redis-cli pipe = %+v", o)
	}

	// Direct lexSQL coverage.
	sqlCases := []struct {
		sql         string
		destructive bool
		unparsed    bool
	}{
		{"   ", false, false},
		{"-- DROP TABLE x", false, false},
		{"-- comment\nSELECT 1;", false, false},
		{"/* DROP TABLE x */ SELECT 1", false, false},
		{"/* unclosed comment", false, true},
		{"/*!50000 DROP TABLE x */", true, false},
		{"/*!50000 unclosed", false, true},
		{"SELECT $$DROP TABLE x$$;", false, false},
		{"SELECT $tag$TRUNCATE t$tag$;", false, false},
		{"SELECT 'it''s \\'safe\\' DROP TABLE x', \"DROP\", `TRUNCATE`;", false, false},
		{"ALTER TABLE users DROP COLUMN bio;", true, false},
		{"UPDATE users SET active = 0;", true, false},
		{"UPDATE users SET active = 0 WHERE true;", true, false},
		{"DELETE FROM users WHERE 1;", true, false},
		{"DELETE FROM users WHERE 1 = 1;", true, false},
		{"DELETE FROM users WHERE id IS NOT NULL;", true, false},
		{"DELETE FROM users WHERE id IS NOT NULL AND expired = 1;", false, false},
		{"DELETE FROM users WHERE 1 LIMIT 10;", true, false},
		{"DELETE FROM users WHERE;", true, false},
		{"DROP SCHEMA public;", true, false},
		{"DROP COLLECTION logs;", true, false},
	}
	for _, tc := range sqlCases {
		v := lexSQL(tc.sql)
		if v.Destructive != tc.destructive || v.Unparsed != tc.unparsed {
			t.Errorf("lexSQL(%q) = %+v, want destructive=%v unparsed=%v", tc.sql, v, tc.destructive, tc.unparsed)
		}
	}
}

func TestGitComprehensive(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()

	// stripGitGlobals.
	args, cwd := stripGitGlobals([]string{
		"git", "-C", "/opt/repo", "--git-dir", "/opt/g", "--git-dir=/opt/g2",
		"--work-tree", "/opt/w", "--work-tree=/opt/w2", "-c", "a=1", "-cb=2",
		"--namespace", "ns", "--bare", "--no-pager", "-p", "--paginate", "status",
	}, work)
	if cwd != "/opt/repo" || len(args) != 2 || args[1] != "status" {
		t.Errorf("stripGitGlobals = (%v, %q)", args, cwd)
	}
	_, cwd2 := stripGitGlobals([]string{"git", "-C/opt/repo2", "push"}, work)
	if cwd2 != "/opt/repo2" {
		t.Errorf("stripGitGlobals -Cjoined = %q", cwd2)
	}
	if o := Decide(baseInput(t, home, work, "git")); o.Action != "allow" {
		t.Errorf("bare git = %+v", o)
	}

	// git reset --hard: clean, >20 dirty lines, timeout, errDrop, non-repo error.
	mkGit := func(statusFn func(string) (string, error), stashFn func(string) (int, error), argv ...string) Input {
		in := baseInput(t, home, work, argv...)
		in.GitStatus = statusFn
		in.StashN = stashFn
		return in
	}
	if o := Decide(mkGit(func(string) (string, error) { return "", nil }, nil, "git", "reset", "--hard")); o.Action != "allow" {
		t.Errorf("clean reset --hard = %+v", o)
	}
	var manyLines strings.Builder
	for i := 0; i < 25; i++ {
		fmt.Fprintf(&manyLines, " M file%02d.go\n", i)
	}
	oMany := Decide(mkGit(func(string) (string, error) { return manyLines.String(), nil }, nil, "git", "reset", "--hard"))
	if oMany.Action != "catch" || oMany.Affected.Count != 25 || len(oMany.Affected.Top) != 20 {
		t.Errorf("dirty 25 reset --hard = %+v", oMany)
	}
	oTimeout := Decide(mkGit(func(string) (string, error) { return "", context.DeadlineExceeded }, nil, "git", "reset", "--hard"))
	if oTimeout.Action != "catch" || !oTimeout.Affected.TimedOut {
		t.Errorf("timeout reset --hard = %+v", oTimeout)
	}
	oDrop := Decide(mkGit(func(string) (string, error) { return "", errDrop }, nil, "git", "reset", "--hard"))
	if oDrop.Action != "fail" || oDrop.Exit != 122 {
		t.Errorf("errDrop reset --hard = %+v", oDrop)
	}
	oErr := Decide(mkGit(func(string) (string, error) { return "", errors.New("not a git repo") }, nil, "git", "reset", "--hard"))
	if oErr.Action != "allow" || oErr.LogNote != "git_status_error" {
		t.Errorf("non-repo reset --hard = %+v", oErr)
	}

	// git clean, checkout, restore, stash, push, branch, filter-repo.
	if o := Decide(mkGit(func(string) (string, error) { return "?? a.txt\n", nil }, nil, "git", "clean", "-fd")); o.Action != "catch" {
		t.Errorf("git clean -fd dirty = %+v", o)
	}
	if o := Decide(mkGit(func(string) (string, error) { return "?? a.txt\n", nil }, nil, "git", "clean", "--force")); o.Action != "catch" {
		t.Errorf("git clean --force dirty = %+v", o)
	}
	if o := Decide(mkGit(nil, nil, "git", "clean", "-n")); o.Action != "allow" {
		t.Errorf("git clean -n = %+v", o)
	}
	if o := Decide(mkGit(nil, nil, "git", "checkout", "main")); o.Action != "allow" {
		t.Errorf("git checkout main = %+v", o)
	}
	if o := Decide(mkGit(func(string) (string, error) { return " M a\n", nil }, nil, "git", "checkout", "./")); o.Action != "catch" {
		t.Errorf("git checkout ./ dirty = %+v", o)
	}
	if o := Decide(mkGit(nil, nil, "git", "restore", "--staged")); o.Action != "allow" {
		t.Errorf("git restore --staged (no paths) = %+v", o)
	}
	if o := Decide(mkGit(func(string) (string, error) { return " M a\n", nil }, nil, "git", "restore", "-s", "HEAD", "--", "a")); o.Action != "catch" {
		t.Errorf("git restore -s HEAD -- a = %+v", o)
	}

	// stash drop / clear.
	if o := Decide(mkGit(nil, func(string) (int, error) { return 3, nil }, "git", "stash", "drop")); o.Action != "catch" || o.Affected.Count != 3 {
		t.Errorf("git stash drop (3) = %+v", o)
	}
	if o := Decide(mkGit(nil, func(string) (int, error) { return 0, nil }, "git", "stash", "clear")); o.Action != "allow" {
		t.Errorf("git stash clear (0) = %+v", o)
	}
	if o := Decide(mkGit(nil, func(string) (int, error) { return 0, errors.New("boom") }, "git", "stash", "drop")); o.Action != "catch" || !o.Affected.TimedOut {
		t.Errorf("git stash drop (err) = %+v", o)
	}

	// push variants.
	for _, argv := range [][]string{
		{"git", "push", "-f", "origin", "main"},
		{"git", "push", "--force-with-lease=false", "origin", "main"},
		{"git", "push", "--mirror", "origin"},
		{"git", "push", "origin", ":old-branch"},
	} {
		if o := Decide(baseInput(t, home, work, argv...)); o.Action != "catch" {
			t.Errorf("%v = %+v, want catch", argv, o)
		}
	}
	for _, argv := range [][]string{
		{"git", "push", "--force-with-lease=main", "origin", "main"},
		{"git", "push", "origin", "main"},
	} {
		if o := Decide(baseInput(t, home, work, argv...)); o.Action != "allow" {
			t.Errorf("%v = %+v, want allow", argv, o)
		}
	}

	// branch & filter-repo.
	if o := Decide(baseInput(t, home, work, "git", "branch", "-vD", "feat")); o.Action != "catch" {
		t.Errorf("git branch -vD = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "git", "branch", "-d", "feat")); o.Action != "allow" {
		t.Errorf("git branch -d = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "git", "filter-repo", "--path", "x")); o.Action != "catch" {
		t.Errorf("git filter-repo = %+v", o)
	}

	// itoa edge cases.
	if itoa(0) != "0" || itoa(42) != "42" || itoa(-7) != "-7" {
		t.Errorf("itoa unexpected: %q %q %q", itoa(0), itoa(42), itoa(-7))
	}
}

func TestInfraAndPower(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()

	catches := [][]string{
		{"docker", "rm", "-v", "web"},
		{"docker", "rm", "--volumes", "web"},
		{"docker", "volume", "rm", "data"},
		{"docker", "system", "prune", "-a", "--volumes"},
		{"docker", "system", "prune", "--all", "--volumes"},
		{"docker", "compose", "down", "-v"},
		{"docker", "compose", "-f", "compose.yml", "down", "--volumes"},
		{"kubectl", "delete", "pod", "--all"},
		{"kubectl", "delete", "pod", "-A"},
		{"kubectl", "delete", "pod", "--all-namespaces"},
		{"kubectl", "delete", "ns", "staging"},
		{"kubectl", "delete", "namespace", "staging"},
		{"kubectl", "delete", "namespaces", "staging"},
		{"helm", "uninstall", "web"},
		{"helm", "delete", "web"},
		{"terraform", "destroy"},
		{"terraform", "apply", "-destroy"},
		{"terraform", "apply", "-auto-approve"},
		{"terraform", "apply", "--auto-approve"},
		{"aws", "s3", "rm", "s3://bucket/prefix", "--recursive"},
		{"gsutil", "rm", "-r", "gs://bucket/prefix"},
		{"gcloud", "compute", "instances", "delete", "vm1"},
		{"crontab", "-r"},
		{"iptables", "-F"},
		{"iptables", "--flush"},
		{"userdel", "-r", "alice"},
		{"systemctl", "poweroff"},
		{"systemctl", "reboot"},
		{"systemctl", "halt"},
		{"systemctl", "stop"},
		{"systemctl", "disable"},
		{"reboot"},
		{"shutdown", "-h", "now"},
		{"halt"},
		{"poweroff"},
	}
	for _, argv := range catches {
		if o := Decide(baseInput(t, home, work, argv...)); o.Action != "catch" {
			t.Errorf("%v = %+v, want catch", argv, o)
		}
	}

	// Empty Hostname defaults to "this-host" in decidePower.
	noHost := baseInput(t, home, work, "reboot")
	noHost.Hostname = ""
	if o := Decide(noHost); o.Action != "catch" || o.Safer != "this-host" {
		t.Errorf("reboot empty hostname = %+v", o)
	}

	allows := [][]string{
		{"docker"},
		{"docker", "rm", "web"},
		{"docker", "system", "prune", "-a"},
		{"docker", "compose", "down"},
		{"kubectl", "get", "pods"},
		{"kubectl", "delete", "-n", "default", "pod", "web"},
		{"helm", "list"},
		{"terraform"},
		{"terraform", "plan"},
		{"aws", "s3", "ls"},
		{"gsutil", "ls", "gs://bucket"},
		{"gcloud", "compute", "instances", "list"},
		{"crontab", "-l"},
		{"iptables", "-L"},
		{"userdel", "alice"},
		{"systemctl", "status", "web.service"},
	}
	for _, argv := range allows {
		if o := Decide(baseInput(t, home, work, argv...)); o.Action != "allow" {
			t.Errorf("%v = %+v, want allow", argv, o)
		}
	}

	// parseSystemctl coverage.
	verb, units, user := parseSystemctl([]string{"systemctl", "--user", "--no-block", "-t", "service", "-H", "host1", "stop", "--", "a.service", "b.service"})
	if verb != "stop" || !user || len(units) != 2 || units[0] != "a.service" || units[1] != "b.service" {
		t.Errorf("parseSystemctl = (%q, %v, %v)", verb, units, user)
	}

	// Harmless stub systemctl binary on PATH to exercise unitActive.
	stubDir := t.TempDir()
	stub := filepath.Join(stubDir, "systemctl")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nif [ \"$2\" = \"active.service\" ] || [ \"$3\" = \"active.service\" ] || [ \"$4\" = \"active.service\" ]; then printf 'active\\n'; else printf 'inactive\\n'; fi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubDir+":"+os.Getenv("PATH"))
	if o := Decide(baseInput(t, home, work, "systemctl", "--user", "stop", "active.service")); o.Action != "catch" {
		t.Errorf("systemctl stop active stub = %+v, want catch", o)
	}
	if o := Decide(baseInput(t, home, work, "systemctl", "stop", "idle.service")); o.Action != "allow" {
		t.Errorf("systemctl stop inactive stub = %+v, want allow", o)
	}
}

func TestWrappersSudoAndFlags(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()

	// busybox / toybox / coreutils.
	if o := Decide(baseInput(t, home, work, "busybox")); o.Action != "allow" || !o.ParseFallthrough {
		t.Errorf("bare busybox = %+v", o)
	}
	for _, multi := range []string{"busybox", "toybox", "coreutils"} {
		if o := Decide(baseInput(t, home, work, multi, "rm", "-rf", "/")); o.Action != "hardblock" {
			t.Errorf("%s rm -rf / = %+v, want hardblock", multi, o)
		}
	}

	// Unwrap all wrapper tools.
	wrapped := [][]string{
		{"env", "-u", "FOO", "-C", work, "A=1", "--", "rm", "-rf", "/"},
		{"timeout", "-s", "KILL", "-k", "5s", "10s", "rm", "-rf", "/"},
		{"nice", "-n", "10", "--adjustment", "5", "-5", "rm", "-rf", "/"},
		{"ionice", "-c", "2", "-n", "7", "rm", "-rf", "/"},
		{"flock", "-n", filepath.Join(work, "lock"), "rm", "-rf", "/"},
		{"watch", "-n", "2", "-d", "rm", "-rf", "/"},
		{"nohup", "rm", "-rf", "/"},
		{"setsid", "-w", "rm", "-rf", "/"},
		{"stdbuf", "-oL", "rm", "-rf", "/"},
		{"command", "-p", "rm", "-rf", "/"},
	}
	for _, argv := range wrapped {
		if o := Decide(baseInput(t, home, work, argv...)); o.Action != "hardblock" {
			t.Errorf("%v = %+v, want hardblock", argv, o)
		}
	}

	t.Run("watch -e and -q unwrap", func(t *testing.T) {
		t.Skip("watch -e/-q argument handling not yet updated")
		for _, tc := range []struct {
			argv []string
			want string
		}{
			{[]string{"watch", "-e", "rm", "-rf", "/"}, "hardblock"},
			{[]string{"watch", "-q", "5", "rm", "-rf", "/etc"}, "catch"},
		} {
			if o := Decide(baseInput(t, home, work, tc.argv...)); o.Action != tc.want {
				t.Errorf("%v = %+v, want %s", tc.argv, o, tc.want)
			}
		}
	})

	// Sudo / doas branches.
	if o := Decide(baseInput(t, home, work, "sudo", "bash", "-c", "rm -rf /")); o.Action != "hardblock" {
		t.Errorf("sudo bash -c rm -rf / = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "sudo", "sh", "-lc", "rm -rf /")); o.Action != "hardblock" {
		t.Errorf("sudo sh -lc rm -rf / = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "sudo", "bash", "-c", "echo ok")); o.Action != "allow" || o.LogNote != "sudo_shell_limit" {
		t.Errorf("sudo bash -c echo = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "sudo", "-e", "/etc/hosts")); o.Action != "allow" || !o.ParseFallthrough {
		t.Errorf("sudo -e = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "sudo", "-i")); o.Action != "catch" && !o.ParseFallthrough {
		t.Errorf("sudo -i = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "sudo", "-u", "alice", "FOO=1", "--", "rm", "-rf", "/")); o.Action != "hardblock" {
		t.Errorf("sudo -u FOO=1 -- rm -rf / = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "sudo", "-g", "staff", "-C", "3", "-p", "pw:", "rm", "-rf", "/etc")); o.Action != "catch" {
		t.Errorf("sudo -g -C -p rm -rf /etc = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "sudo", "xargs", "echo")); o.Action != "allow" {
		t.Errorf("sudo xargs echo = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "doas", "-u", "root")); o.Action != "catch" || !o.Approve {
		t.Errorf("doas -u root = %+v", o)
	}
	if isAssignWord("=bad") || isAssignWord("BAD-KEY=1") || isAssignWord("plain") || !isAssignWord("OK_1=val") {
		t.Error("unexpected isAssignWord results")
	}

	// parseArgs edge cases.
	p := parseArgs([]string{"cmd", "--flag=v", "--takes", "val", "-m644", "-r", "--", "-literal"}, flagSet{
		rec:   []string{"r"},
		takes: map[string]bool{"takes": true, "m": true},
	})
	if !p.rec || !p.has("flag") || !p.has("takes") || !p.has("m") || len(p.ops) != 1 || p.ops[0] != "-literal" {
		t.Errorf("parseArgs = %+v", p)
	}
	if emptyP := parseArgs(nil, flagSet{}); len(emptyP.ops) != 0 {
		t.Errorf("parseArgs(nil) = %+v", emptyP)
	}
}

func TestRemovePermCopyRsyncDDOverwrite(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()

	// Empty argv and zero Config/Cwd defaults.
	if o := Decide(Input{}); o.Action != "allow" {
		t.Errorf("Decide empty = %+v", o)
	}

	// Remove variants: bulk threshold, near threshold, tree files/bytes, timeout, buildExempt, brainDelete, logWipe, approvableGlob, holdsGit.
	bulkDir := t.TempDir()
	var sixFiles []string
	for i := 0; i < 6; i++ {
		f := filepath.Join(bulkDir, fmt.Sprintf("f%d.txt", i))
		data := []byte("hello")
		if i == 0 {
			data = []byte(strings.Repeat("a", 8192))
		}
		if err := os.WriteFile(f, data, 0o600); err != nil {
			t.Fatal(err)
		}
		sixFiles = append(sixFiles, f)
	}
	inBulk := baseInput(t, home, bulkDir, append([]string{"rm"}, sixFiles...)...)
	inBulk.Config.Thresholds.BulkTargets = 5
	if o := Decide(inBulk); o.Action != "catch" || o.Level != "bulk" {
		t.Errorf("rm 6 files (limit 5) = %+v", o)
	}
	inNear := baseInput(t, home, bulkDir, append([]string{"unlink"}, sixFiles[:4]...)...)
	inNear.Config.Thresholds.BulkTargets = 5
	if o := Decide(inNear); o.Action != "allow" || !o.Near || o.Affected.Count != 4 {
		t.Errorf("unlink 4 files (limit 5) = %+v, want allow+Near", o)
	}

	// treeOrAllow: TreeFiles, TreeBytes, Near, Deadline timeout.
	inTreeFiles := baseInput(t, home, work, "rm", "-rf", bulkDir)
	inTreeFiles.Config.Thresholds.TreeFiles = 3
	if o := Decide(inTreeFiles); o.Action != "catch" || o.Level != "bulk" {
		t.Errorf("rm -rf tree > TreeFiles = %+v", o)
	}
	inTreeBytes := baseInput(t, home, work, "rm", "-rf", bulkDir)
	inTreeBytes.Config.Thresholds.TreeFiles = 100
	inTreeBytes.Config.Thresholds.TreeBytes = 1
	if o := Decide(inTreeBytes); o.Action != "catch" || !o.Affected.HaveBytes {
		t.Errorf("rm -rf tree > TreeBytes = %+v", o)
	}
	inTreeTimeout := baseInput(t, home, work, "rm", "-rf", bulkDir)
	inTreeTimeout.Deadline = time.Now().Add(-time.Second)
	if o := Decide(inTreeTimeout); o.Action != "catch" || !o.Affected.TimedOut {
		t.Errorf("rm -rf expired deadline = %+v", o)
	}

	// Build output exemption inside a .spotter-sh-root project vs inside home.
	proj := filepath.Join(work, "proj")
	nm := filepath.Join(proj, "node_modules")
	if err := os.MkdirAll(nm, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, ".spotter-sh-root"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := os.WriteFile(filepath.Join(nm, fmt.Sprintf("m%d.js", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inBuild := baseInput(t, home, proj, "rm", "-rf", nm)
	inBuild.Config.Thresholds.TreeFiles = 2
	if o := Decide(inBuild); o.Action != "allow" {
		t.Errorf("rm -rf project/node_modules = %+v, want allow (buildExempt)", o)
	}
	homeNM := filepath.Join(home, "node_modules")
	if err := os.MkdirAll(homeNM, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homeNM, "a.js"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	inHomeNM := baseInput(t, home, home, "rm", "-rf", homeNM)
	inHomeNM.Config.Thresholds.TreeFiles = 1
	if o := Decide(inHomeNM); o.Action != "catch" {
		t.Errorf("rm -rf home/node_modules = %+v, want catch (refusedProject)", o)
	}

	// brainDelete via SPOTTER_SH_BRAIN: single note allowed, two notes caught, folder caught.
	brain := filepath.Join(work, "notes")
	brainSub := filepath.Join(brain, "topic")
	if err := os.MkdirAll(brainSub, 0o755); err != nil {
		t.Fatal(err)
	}
	note1 := filepath.Join(brainSub, "n1.md")
	note2 := filepath.Join(brainSub, "n2.md")
	if err := os.WriteFile(note1, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(note2, []byte("2"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SPOTTER_SH_BRAIN", brain)
	if o := Decide(baseInput(t, home, work, "rm", note1)); o.Action != "allow" {
		t.Errorf("rm single brain note = %+v, want allow", o)
	}
	if o := Decide(baseInput(t, home, work, "rm", note1, note2)); o.Action != "catch" {
		t.Errorf("rm two brain notes = %+v, want catch", o)
	}
	if o := Decide(baseInput(t, home, work, "rm", "-rf", brainSub)); o.Action != "catch" {
		t.Errorf("rm -rf brain subdir = %+v, want catch", o)
	}

	// logWipe & systemDirNode & approvableGlob & holdsGit one level down.
	if o := Decide(baseInput(t, home, work, "rm", "-rf", "/var/log")); o.Action != "catch" {
		t.Errorf("rm -rf /var/log = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "rm", "-rf", "/var/log/app")); o.Action != "catch" {
		t.Errorf("rm -rf /var/log/app = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "rm", "-f", "/var/log/single.log")); o.Action != "allow" {
		t.Errorf("rm -f /var/log/single.log = %+v, want allow", o)
	}
	if o := Decide(baseInput(t, home, work, "rm", "-rf", "/opt")); o.Action != "catch" {
		t.Errorf("rm -rf /opt = %+v", o)
	}
	for _, glob := range []string{"~/proj/*/", "/home/user/proj/*/", "/root/proj/*/", "/var/data/*", "/var/.cache/*"} {
		if _, ok := approvableGlob([]string{glob}, home); !ok {
			t.Errorf("approvableGlob(%q) = false, want true", glob)
		}
	}
	parentOfRepo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(parentOfRepo, "child", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if o := Decide(baseInput(t, home, work, "rm", "-rf", parentOfRepo)); o.Action != "catch" {
		t.Errorf("rm -rf parent of git repo = %+v, want catch", o)
	}

	// decidePerm: chown, chgrp, chmod -h, permsBreak (/etc/sudoers, /tmp, setgid tree), tighteningMode, bulk perm.
	safeFile := filepath.Join(work, "a.txt")
	if err := os.WriteFile(safeFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if o := Decide(baseInput(t, home, work, "chown", "alice:staff", safeFile)); o.Action != "allow" {
		t.Errorf("chown safe = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "chgrp", "staff", safeFile)); o.Action != "allow" {
		t.Errorf("chgrp safe = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "chmod", "-h", "600", safeFile)); o.Action != "allow" {
		t.Errorf("chmod -h safe = %+v", o)
	}
	if !sensitiveBreak("/etc/sudoers", "644") || sensitiveBreak("/etc/sudoers", "0440") {
		t.Error("unexpected /etc/sudoers sensitiveBreak")
	}
	if !sensitiveBreak("/tmp", "777") || sensitiveBreak("/tmp", "1777") {
		t.Error("unexpected /tmp sensitiveBreak")
	}
	sgidDir := t.TempDir()
	sgidFile := filepath.Join(sgidDir, "bin")
	if err := os.WriteFile(sgidFile, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sgidFile, 0o755|os.ModeSetgid); err == nil {
		if st, err := os.Lstat(sgidFile); err == nil && st.Mode()&os.ModeSetgid != 0 {
			if o := Decide(baseInput(t, home, work, "chmod", "-R", "777", sgidDir)); o.Action != "catch" {
				t.Errorf("chmod -R 777 setgid tree = %+v, want catch", o)
			}
		}
	}
	for _, tc := range []struct {
		mode string
		rec  bool
		want bool
	}{
		{"", false, false},
		{"600", false, true},
		{"600", true, false},
		{"700", true, true},
		{"0500", true, true},
		{"644", false, false},
		{"12", false, false},
		{"go-rwx,o-w", true, true},
		{"u-x", true, false},
		{"u-x", false, true},
		{"o+w", false, false},
		{"go-z", false, false},
	} {
		if got := tighteningMode(tc.mode, tc.rec); got != tc.want {
			t.Errorf("tighteningMode(%q, %v) = %v, want %v", tc.mode, tc.rec, got, tc.want)
		}
	}
	inPermBulk := baseInput(t, home, bulkDir, append([]string{"chmod", "644"}, sixFiles...)...)
	inPermBulk.Config.Thresholds.BulkTargets = 4
	if o := Decide(inPermBulk); o.Action != "catch" || o.Level != "bulk" {
		t.Errorf("chmod bulk = %+v", o)
	}
	inPermRec := baseInput(t, home, work, "chmod", "-R", "644", bulkDir)
	inPermRec.Config.Thresholds.RecursivePermFiles = 2
	if o := Decide(inPermRec); o.Action != "catch" || o.Level != "bulk" {
		t.Errorf("chmod -R > RecursivePermFiles = %+v", o)
	}

	// decideCopy: cp -t, mv /, mv protected, cp into /usr/bin, cp -n protected, ln -s/ln -sf/ln -sn, overwrite bulk.
	dstDir := t.TempDir()
	if o := Decide(baseInput(t, home, work, "cp", "-t", dstDir, safeFile)); o.Action != "allow" {
		t.Errorf("cp -t safe = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "mv", "/", dstDir)); o.Action != "hardblock" {
		t.Errorf("mv / = %+v, want hardblock", o)
	}
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	protFile := filepath.Join(home, ".config", "app.conf")
	if err := os.MkdirAll(filepath.Dir(protFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(protFile, []byte("conf"), 0o600); err != nil {
		t.Fatal(err)
	}
	if o := Decide(baseInput(t, home, work, "mv", sshDir, dstDir)); o.Action != "catch" {
		t.Errorf("mv sshDir = %+v, want catch", o)
	}
	if o := Decide(baseInput(t, home, work, "cp", safeFile, "/usr/bin/spotter-fake-tool")); o.Action != "catch" {
		t.Errorf("cp to /usr/bin = %+v, want catch", o)
	}
	if o := Decide(baseInput(t, home, work, "cp", "-n", safeFile, protFile)); o.Action != "allow" {
		t.Errorf("cp -n existing protected = %+v, want allow", o)
	}
	if o := Decide(baseInput(t, home, work, "ln", "-s", safeFile, protFile)); o.Action != "catch" {
		t.Errorf("ln -s onto protected file = %+v, want catch", o)
	}
	if o := Decide(baseInput(t, home, work, "ln", "-sf", safeFile, sshDir)); o.Action != "catch" {
		t.Errorf("ln -sf onto protected dir = %+v, want catch", o)
	}
	if o := Decide(baseInput(t, home, work, "ln", "-sn", safeFile, filepath.Join(dstDir, "link"))); o.Action != "allow" {
		t.Errorf("ln -sn safe = %+v, want allow", o)
	}
	// Overwrite threshold exceeded.
	owDst := t.TempDir()
	for i := 0; i < 4; i++ {
		if err := os.WriteFile(filepath.Join(owDst, fmt.Sprintf("f%d.txt", i)), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inOW := baseInput(t, home, bulkDir, append(append([]string{"cp"}, sixFiles[:4]...), owDst)...)
	inOW.Config.Thresholds.OverwriteFiles = 2
	if o := Decide(inOW); o.Action != "catch" || o.Level != "bulk" {
		t.Errorf("cp overwrite bulk = %+v", o)
	}

	// decideRsync: local --delete over/under/timeout/protected, remote non-delete, rsync://.
	rsSrc := t.TempDir()
	rsDst := t.TempDir()
	if err := os.WriteFile(filepath.Join(rsSrc, "keep.txt"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rsDst, "keep.txt"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if err := os.WriteFile(filepath.Join(rsDst, fmt.Sprintf("extra%d.txt", i)), []byte("e"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inRsOver := baseInput(t, home, work, "rsync", "-e", "ssh", "--exclude", "*.tmp", "--delete", "--", rsSrc, rsDst)
	inRsOver.Config.Thresholds.TreeFiles = 2
	if o := Decide(inRsOver); o.Action != "catch" || o.Level != "bulk" || o.Affected.Count != 4 {
		t.Errorf("rsync --delete > TreeFiles = %+v", o)
	}
	inRsUnder := baseInput(t, home, work, "rsync", "--delete", rsSrc, rsDst)
	inRsUnder.Config.Thresholds.TreeFiles = 10
	if o := Decide(inRsUnder); o.Action != "allow" {
		t.Errorf("rsync --delete <= TreeFiles = %+v", o)
	}
	inRsTO := baseInput(t, home, work, "rsync", "--delete", rsSrc, rsDst)
	inRsTO.Deadline = time.Now().Add(-time.Second)
	if o := Decide(inRsTO); o.Action != "catch" || !o.Affected.TimedOut {
		t.Errorf("rsync --delete timeout = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "rsync", "--delete", rsSrc, sshDir)); o.Action != "catch" {
		t.Errorf("rsync --delete protected = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "rsync", rsSrc, "ops@host1.example.com:/opt/app/")); o.Action != "allow" || o.LogNote != "remote_target" {
		t.Errorf("rsync remote no delete = %+v", o)
	}
	if !isRemote("rsync://example.com/module") || isRemote("/local/path") {
		t.Error("unexpected isRemote results")
	}

	// decideDD & decideDiskTool.
	if o := Decide(baseInput(t, home, work, "dd", "if=/dev/zero", "of=/dev/nvme0n1")); o.Action != "hardblock" {
		t.Errorf("dd nvme = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "dd", "if=/dev/zero", "of=/usr/bin/fake")); o.Action != "catch" {
		t.Errorf("dd /usr/bin = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "dd", "if=/dev/zero", "of="+protFile)); o.Action != "catch" {
		t.Errorf("dd protected = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "dd", "if=/dev/zero", "of="+safeFile)); o.Action != "allow" {
		t.Errorf("dd safe = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "parted", "/dev/mmcblk0")); o.Action != "hardblock" {
		t.Errorf("parted disk = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "fdisk", "-l")); o.Action != "allow" {
		t.Errorf("fdisk -l = %+v", o)
	}

	// decideOverwriteTool: tar, unzip, sed, perl, truncate.
	for _, argv := range [][]string{
		{"tar", "--overwrite", "-xf", "a.tar", protFile},
		{"tar", "--recursive-unlink", "-xf", "a.tar", protFile},
		{"unzip", "-o", "a.zip", protFile},
		{"sed", "-i", "s/a/b/", protFile},
		{"perl", "-pi", "-e", "s/a/b/", protFile},
		{"truncate", "-s", "0", protFile},
		{"truncate", "-s0", protFile},
		{"truncate", "--size=0", protFile},
	} {
		if o := Decide(baseInput(t, home, work, argv...)); o.Action != "catch" {
			t.Errorf("%v = %+v, want catch", argv, o)
		}
	}
	for _, argv := range [][]string{
		{"tar", "-xf", "a.tar", safeFile},
		{"unzip", "a.zip", safeFile},
		{"sed", "s/a/b/", safeFile},
		{"perl", "-e", "1", safeFile},
		{"truncate", "-s", "10", safeFile},
	} {
		if o := Decide(baseInput(t, home, work, argv...)); o.Action != "allow" {
			t.Errorf("%v = %+v, want allow", argv, o)
		}
	}
	inTruncBulk := baseInput(t, home, bulkDir, append([]string{"truncate", "-s", "0"}, sixFiles...)...)
	inTruncBulk.Config.Thresholds.OverwriteFiles = 3
	if o := Decide(inTruncBulk); o.Action != "catch" || o.Level != "bulk" {
		t.Errorf("truncate bulk = %+v", o)
	}
}

func TestFindAndLauncher(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	sub := filepath.Join(work, "deep", "inner")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if err := os.WriteFile(filepath.Join(work, fmt.Sprintf("a%d.tmp", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sub, "deep.LOG"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(work, "sym.tmp")
	if err := os.Symlink(filepath.Join(work, "a0.tmp"), sym); err != nil {
		t.Fatal(err)
	}

	// parseFind expression operators: -a, -o, !, (), comma, -L/-H/-P/-follow, -iname, -type, -maxdepth/-mindepth, -path, -xdev.
	spec := parseFind([]string{
		"find", "-L", "-H", "-P", "-follow", work, "-xdev", "-mindepth", "1", "-maxdepth", "2",
		"(", "-name", "*.tmp", "-o", "-iname", "*.log", ")", "-a", "!", "-type", "d", ",", "-delete",
	})
	if !spec.delete || !spec.follow || !spec.followArg || spec.minDepth != 1 || spec.maxDepth != 2 {
		t.Errorf("parseFind = %+v", spec)
	}
	if !spec.touches("foo.tmp", 0) || !spec.touches("foo.LOG", 0) {
		t.Error("spec.touches should match .tmp and .LOG files")
	}

	// countFind & findMatch direct checks.
	n, _, timed := countFind(work, spec, time.Now().Add(time.Minute))
	if timed || n < 4 {
		t.Errorf("countFind = (%d, timed=%v), want >=4", n, timed)
	}
	_, _, timedExp := countFind(work, spec, time.Now().Add(-time.Second))
	if !timedExp {
		t.Error("countFind expired deadline should time out")
	}
	if st, err := os.Lstat(sym); err == nil {
		linkSpec := parseFind([]string{"find", work, "-type", "l", "-name", "*.tmp"})
		if !findMatch("sym.tmp", st, linkSpec) {
			t.Error("findMatch symlink should match -type l")
		}
		dirSpec := parseFind([]string{"find", work, "-type", "d"})
		if findMatch("sym.tmp", st, dirSpec) {
			t.Error("findMatch symlink should not match -type d")
		}
	}

	// -exec variants: rm +, rm ;, mv ;, chmod ;, truncate ;, sh -c rm +, sh -c redirect truncate ;, echo +.
	inExecBulk := baseInput(t, home, work, "find", work, "-name", "*.tmp", "-exec", "rm", "{}", "+")
	inExecBulk.Config.Thresholds.BulkTargets = 2
	if o := Decide(inExecBulk); o.Action != "catch" || o.Level != "bulk" {
		t.Errorf("find -exec rm {} + bulk = %+v", o)
	}
	if o := Decide(baseInput(t, home, work, "find", work, "-name", "*.tmp", "-exec", "rm", "{}", ";")); o.Action != "allow" || o.LogNote != "per_file_exec" {
		t.Errorf("find -exec rm {} ; = %+v, want per_file_exec", o)
	}
	if o := Decide(baseInput(t, home, work, "find", work, "-name", "*.tmp", "-exec", "echo", "{}", "+")); o.Action != "allow" {
		t.Errorf("find -exec echo {} + = %+v, want allow", o)
	}
	inExecSh := baseInput(t, home, work, "find", work, "-name", "*.tmp", "-exec", "sh", "-c", `rm "$@"`, "_", "{}", "+")
	inExecSh.Config.Thresholds.BulkTargets = 2
	if o := Decide(inExecSh); o.Action != "catch" {
		t.Errorf("find -exec sh -c rm = %+v, want catch", o)
	}
	inExecTrunc := baseInput(t, home, work, "find", work, "-name", "*.tmp", "-exec", "sh", "-c", `cat /dev/null > "$1"`, "_", "{}", ";")
	inExecTrunc.Config.Thresholds.OverwriteFiles = 2
	if o := Decide(inExecTrunc); o.Action != "catch" {
		t.Errorf("find -exec sh -c > $1 = %+v, want catch", o)
	}
	if !shellTruncatesArg(`> "$1"`) || !shellTruncatesArg(`>| ${1}`) || shellTruncatesArg(`echo ok >> "$1"`) || shellTruncatesArg(`echo '> "$1"'`) {
		t.Error("unexpected shellTruncatesArg results")
	}

	// judgeDelete: ~/.config/app.log is allowed by configLog; bulk over limit catches; timeout catches.
	cfgDir := filepath.Join(home, ".config", "app")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "run.log"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if o := Decide(baseInput(t, home, home, "find", cfgDir, "-name", "*.log", "-delete")); o.Action != "allow" {
		t.Errorf("find ~/.config/app -name *.log -delete = %+v, want allow (configLog)", o)
	}
	inFindDelBulk := baseInput(t, home, work, "find", work, "-name", "*.tmp", "-delete")
	inFindDelBulk.Config.Thresholds.BulkTargets = 2
	if o := Decide(inFindDelBulk); o.Action != "catch" || o.Level != "bulk" {
		t.Errorf("find -delete bulk = %+v", o)
	}
	inFindDelTO := baseInput(t, home, work, "find", work, "-delete")
	inFindDelTO.Deadline = time.Now().Add(-time.Second)
	if o := Decide(inFindDelTO); o.Action != "catch" || !o.Affected.TimedOut {
		t.Errorf("find -delete timeout = %+v", o)
	}

	// findScoped (unmodeled predicate -path) and markerInTree depth handling.
	markRoot := t.TempDir()
	markDeep := filepath.Join(markRoot, "a", "b")
	if err := os.MkdirAll(markDeep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(markDeep, ".spotter-sh-protect"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	inM := baseInput(t, home, markRoot)
	if hit, timed := inM.markerInTree(markRoot, 1); hit || timed {
		t.Errorf("markerInTree maxDepth=1 = (%v, %v), want (false, false)", hit, timed)
	}
	if hit, timed := inM.markerInTree(markRoot, 3); !hit || timed {
		t.Errorf("markerInTree maxDepth=3 = (%v, %v), want (true, false)", hit, timed)
	}
	inM.Deadline = time.Now().Add(-time.Second)
	if _, timed := inM.markerInTree(markRoot, -1); !timed {
		t.Error("markerInTree expired deadline should time out")
	}

	inScoped := baseInput(t, home, work, "find", work, "-path", "*.tmp", "-delete")
	inScoped.Config.Thresholds.TreeFiles = 2
	if o := Decide(inScoped); o.Action != "catch" || o.Level != "bulk" {
		t.Errorf("find -path (findScoped) bulk = %+v", o)
	}

	// decideLauncher (round14.go).
	if o := Decide(baseInput(t, home, work, "at", "now")); o.Action != "catch" || !o.Approve {
		t.Errorf("at now = %+v, want opaque catch", o)
	}
	if o := Decide(baseInput(t, home, work, "systemd-run", "--user", "rm", "-rf", "/")); o.Action != "hardblock" {
		t.Errorf("systemd-run rm -rf / = %+v, want hardblock", o)
	}
	if o := Decide(baseInput(t, home, work, "systemd-run", "--user", "echo", "ok")); o.Action != "allow" {
		t.Errorf("systemd-run echo ok = %+v, want allow", o)
	}
	cronSafe := baseInput(t, home, work, "crontab", "-")
	cronSafe.StdinKind = "file"
	cronSafe.StdinPeek = []byte("0 * * * * echo ok\n")
	if o := Decide(cronSafe); o.Action != "allow" {
		t.Errorf("crontab safe stdin = %+v, want allow", o)
	}
}

func TestProtectRegistryReportWalkDrop(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()

	// ProtectExtra, AllowExtra, custom MarkerFile, sweepNode, glob rule.
	vault := filepath.Join(home, "vault")
	vaultOK := filepath.Join(vault, "tmp")
	if err := os.MkdirAll(vaultOK, 0o755); err != nil {
		t.Fatal(err)
	}
	fVault := filepath.Join(vault, "secret.txt")
	fOK := filepath.Join(vaultOK, "scratch.txt")
	if err := os.WriteFile(fVault, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fOK, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	inProt := baseInput(t, home, work, "rm", fVault)
	inProt.Config.Paths.ProtectExtra = []string{"~/vault/**"}
	inProt.Config.Paths.AllowExtra = []string{"~/vault/tmp/**"}
	if o := Decide(inProt); o.Action != "catch" {
		t.Errorf("ProtectExtra rm = %+v, want catch", o)
	}
	inProt.Argv = []string{"rm", fOK}
	if o := Decide(inProt); o.Action != "allow" {
		t.Errorf("AllowExtra rm = %+v, want allow", o)
	}

	// Custom MarkerFile + child marker detection.
	markedDir := filepath.Join(work, "marked")
	markedChild := filepath.Join(markedDir, "child")
	if err := os.MkdirAll(markedChild, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(markedChild, ".keep-me"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	inMarker := baseInput(t, home, work, "rm", "-rf", markedDir)
	inMarker.Config.Paths.MarkerFile = ".keep-me"
	if o := Decide(inMarker); o.Action != "catch" {
		t.Errorf("custom child marker = %+v, want catch", o)
	}

	// sweepNode on visible children of home.
	vis1 := filepath.Join(home, "alpha.txt")
	vis2 := filepath.Join(home, "beta.txt")
	if err := os.WriteFile(vis1, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vis2, []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Remove vault and add a dotfile so only alpha.txt and beta.txt are visible in home.
	if err := os.RemoveAll(vault); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".hidden"), []byte("h"), 0o600); err != nil {
		t.Fatal(err)
	}
	if why, ok := baseInput(t, home, work).sweepNode([]string{vis1, vis2}); !ok || !strings.Contains(why, "sweep of") {
		t.Errorf("sweepNode visible children = (%q, %v)", why, ok)
	}

	// Glob rule match.
	gr := rule{prefix: "/etc/cron.*", glob: true}
	if !gr.match("/etc/cron.daily") {
		t.Error("glob rule should match /etc/cron.daily")
	}

	// Registry: RegisterProtected, RegisterPack, ResetRegistry.
	t.Cleanup(ResetRegistry)
	ResetRegistry()
	regTarget := filepath.Join(work, "reg-vault", "item.txt")
	if err := os.MkdirAll(filepath.Dir(regTarget), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(regTarget, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	RegisterProtected(filepath.Dir(regTarget) + "/**")
	if o := Decide(baseInput(t, home, work, "rm", regTarget)); o.Action != "catch" {
		t.Errorf("RegisterProtected rm = %+v, want catch", o)
	}
	RegisterPack(func(argv []string, cwd string) *Outcome {
		if len(argv) > 0 && argv[0] == "custom-danger" {
			o := Outcome{Action: "catch", Level: "danger", Case: "Z", Consequence: "custom pack hit"}
			return &o
		}
		return nil
	})
	if o := Decide(baseInput(t, home, work, "custom-danger", "arg")); o.Action != "catch" || o.Case != "Z" {
		t.Errorf("RegisterPack = %+v", o)
	}
	ResetRegistry()

	// Report rendering & Outcome helpers.
	if (Outcome{Action: "allow"}).caught() || !(Outcome{Action: "catch"}).caught() || !(Outcome{Action: "hardblock"}).caught() {
		t.Error("unexpected Outcome.caught()")
	}
	fc := failClosed("boom")
	if fc.Action != "fail" || fc.Exit != 122 || !strings.Contains(fc.Message, "boom") {
		t.Errorf("failClosed = %+v", fc)
	}
	inRep := baseInput(t, home, work)
	if r := inRep.render(Outcome{Action: "fail"}, []string{"rm"}); r.Message == "" {
		t.Error("render(fail) should populate default Message")
	}
	var top25 []string
	for i := 0; i < 25; i++ {
		top25 = append(top25, fmt.Sprintf("/var/data/f%02d", i))
	}
	rendered := inRep.render(Outcome{
		Action:      "catch",
		Level:       "bulk",
		Consequence: "big change",
		Mistake:     "wide glob",
		Safer:       "narrow it",
		Affected: Affected{
			Op:       "chmod",
			Count:    25,
			Top:      top25,
			PermFrom: "0644",
			PermTo:   "0777",
			TimedOut: true,
			Partial:  25,
		},
	}, []string{"chmod", "777", "*"})
	for _, want := range []string{"check timed out", "+ 5 more", "perms   : 0644 -> 0777", "likely consequence", "common mistake", "safer rewrite"} {
		if !strings.Contains(rendered.Report, want) {
			t.Errorf("render missing %q in:\n%s", want, rendered.Report)
		}
	}
	if rendered.Exit != 120 {
		t.Errorf("rendered Exit = %d, want 120", rendered.Exit)
	}

	// walk.go: walkTree on file, missing, dir with symlink, maxFiles/maxBytes/timeout, devOfInfo(nil), isMountRoot.
	walkDir := t.TempDir()
	wFile := filepath.Join(walkDir, "f.txt")
	if err := os.WriteFile(wFile, []byte("hello world"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(wFile, filepath.Join(walkDir, "link")); err != nil {
		t.Fatal(err)
	}
	if ws := walkTree(wFile, 10, 0, time.Now().Add(time.Minute)); ws.Files != 1 {
		t.Errorf("walkTree(file) = %+v", ws)
	}
	if ws := walkTree(filepath.Join(walkDir, "missing"), 10, 0, time.Now().Add(time.Minute)); ws.Files != 0 || ws.Dirs != 0 {
		t.Errorf("walkTree(missing) = %+v", ws)
	}
	if ws := walkTree(walkDir, 10, 0, time.Now().Add(time.Minute)); ws.Files != 2 || ws.Dirs != 1 {
		t.Errorf("walkTree(dir+link) = %+v, want files=2 dirs=1", ws)
	}
	if ws := walkTree(walkDir, 1, 0, time.Now().Add(time.Minute)); ws.Partial == 0 {
		t.Errorf("walkTree(maxFiles=1) partial=0: %+v", ws)
	}
	if ws := walkTree(walkDir, 10, 0, time.Now().Add(-time.Second)); !ws.Timeout {
		t.Errorf("walkTree(expired) = %+v", ws)
	}
	if devOfInfo(nil) != 0 {
		t.Error("devOfInfo(nil) != 0")
	}
	if !isMountRoot("/") {
		t.Error("isMountRoot(/) = false")
	}
	_ = isMountRoot(walkDir)

	// drop.go: PrepareChild, DropThread, signDrop, verifyDrop, TakeDrop.
	if err := PrepareChild(nil); !errors.Is(err, errDrop) {
		t.Errorf("PrepareChild(nil) = %v, want errDrop", err)
	}
	if err := PrepareChild(exec.Command("true")); err != nil {
		t.Errorf("PrepareChild(non-setgid) = %v, want nil", err)
	}
	if err := DropThread(); err != nil {
		t.Errorf("DropThread(non-setgid) = %v, want nil", err)
	}
	tok := signDrop([]byte("0123456789abcdef"), "/bin/true", []string{"true"})
	if !strings.Contains(tok, ".") {
		t.Errorf("signDrop format = %q", tok)
	}
	for _, bad := range []string{"", "no-dot", ".abcd", "abcd.", "zzzz.abcd", strings.Repeat("a", 64) + ".zzzz"} {
		if _, ok := verifyDrop(bad, []string{"true"}); ok {
			t.Errorf("verifyDrop(%q) = true, want false", bad)
		}
	}
	t.Setenv(DropEnv, "bad.token")
	if _, ok := TakeDrop([]string{"true"}); ok {
		t.Error("TakeDrop(bad) = true, want false")
	}
	if _, present := os.LookupEnv(DropEnv); present {
		t.Error("TakeDrop did not clear DropEnv")
	}

	// Ensure fs import is used cleanly via findType check.
	if !findType(fs.ModeDir, "d") || !findType(fs.ModeSymlink, "l") || !findType(0, "f") || !findType(0, "") {
		t.Error("unexpected findType results")
	}
}
