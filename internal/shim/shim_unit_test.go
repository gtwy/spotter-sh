// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package shim

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gtwy/spotter-sh/internal/codes"
	"github.com/gtwy/spotter-sh/internal/config"
	"github.com/gtwy/spotter-sh/internal/engine"
	"github.com/gtwy/spotter-sh/internal/journal"
	"github.com/gtwy/spotter-sh/internal/precheck"
	"github.com/gtwy/spotter-sh/internal/redact"
	"github.com/gtwy/spotter-sh/internal/rollout"
)

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	var buf bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&buf, r)
	}()
	func() {
		defer func() {
			os.Stderr = old
			_ = w.Close()
		}()
		fn()
	}()
	wg.Wait()
	_ = r.Close()
	return buf.String()
}

func chdirTempShim(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })
	return dir
}

func unsetShimEnv(t *testing.T, keys ...string) {
	t.Helper()
	for _, k := range keys {
		orig, had := os.LookupEnv(k)
		_ = os.Unsetenv(k)
		key, hadOrig, valOrig := k, had, orig
		t.Cleanup(func() {
			if hadOrig {
				_ = os.Setenv(key, valOrig)
			} else {
				_ = os.Unsetenv(key)
			}
		})
	}
}

func TestInheritHelpers(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"bash", true},
		{"/bin/sh", true},
		{"dash", true},
		{"zsh", true},
		{"ksh", true},
		{"rm", false},
		{"git", false},
		{"", false},
	} {
		if got := shellBin(tc.name); got != tc.want {
			t.Errorf("shellBin(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}

	if !spotterKey("SPOTTER_SH_MODE") || !spotterKey("SHELLSPOTTER_OK") || spotterKey("PATH") || spotterKey("HOME") {
		t.Errorf("unexpected spotterKey behavior")
	}

	// prefixPath: missing PATH, non-matching PATH, already-prefixed PATH, single-entry PATH.
	p1 := prefixPath([]string{"HOME=/home/user"}, "/opt/shims")
	if !reflect.DeepEqual(p1, []string{"HOME=/home/user", "PATH=/opt/shims"}) {
		t.Errorf("prefixPath missing PATH = %v", p1)
	}
	p2 := prefixPath([]string{"PATH=/usr/bin:/bin"}, "/opt/shims")
	if p2[0] != "PATH=/opt/shims:/usr/bin:/bin" {
		t.Errorf("prefixPath prepend = %v", p2)
	}
	p3 := prefixPath([]string{"PATH=/opt/shims:/usr/bin"}, "/opt/shims")
	if p3[0] != "PATH=/opt/shims:/usr/bin" {
		t.Errorf("prefixPath idempotent = %v", p3)
	}
	p4 := prefixPath([]string{"PATH=/opt/shims"}, "/opt/shims")
	if p4[0] != "PATH=/opt/shims" {
		t.Errorf("prefixPath single = %v", p4)
	}

	// shimDirNow: env override, os.Args[0] with path, os.Args[0] bare.
	t.Run("shimDirNow", func(t *testing.T) {
		unsetShimEnv(t, "SPOTTER_SH_SHIM_DIR", "SHELLSPOTTER_SHIM_DIR")
		t.Setenv("SPOTTER_SH_SHIM_DIR", "/opt/shims")
		if got := shimDirNow(); got != "/opt/shims" {
			t.Errorf("shimDirNow with env = %q", got)
		}
		// childEnv for a shell prefixes PATH with shimDirNow.
		gotEnv := childEnv("/bin/bash", []string{"PATH=/usr/bin"})
		if len(gotEnv) == 0 || !strings.HasPrefix(gotEnv[0], "PATH=/opt/shims:") {
			t.Errorf("childEnv(bash) = %v", gotEnv)
		}

		_ = os.Unsetenv("SPOTTER_SH_SHIM_DIR")
		origArgs := os.Args
		t.Cleanup(func() { os.Args = origArgs })
		os.Args = []string{"/opt/spotter/shims/bash"}
		if got := shimDirNow(); got != "/opt/spotter/shims" {
			t.Errorf("shimDirNow from argv0 = %q", got)
		}
		os.Args = []string{"barecmd"}
		if got := shimDirNow(); got != "" {
			t.Errorf("shimDirNow bare argv0 = %q, want empty", got)
		}
	})
}

func TestShimPathAndResolutionHelpers(t *testing.T) {
	if !shimDirPath("/usr/local/lib/spotter-sh/shims") || !shimDirPath("/home/user/.local/lib/spotter-sh/shims/") {
		t.Error("expected shimDirPath true for standard shim paths")
	}
	if shimDirPath("/usr/bin") || shimDirPath("/var/tmp/shims") {
		t.Error("expected shimDirPath false for non-shim paths")
	}

	dir := t.TempDir()
	if !sameDir(dir, filepath.Join(dir, ".")) || sameDir(dir, filepath.Dir(dir)) {
		t.Error("unexpected sameDir results")
	}

	f1 := filepath.Join(dir, "a")
	f2 := filepath.Join(dir, "b")
	if err := os.WriteFile(f1, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte("y"), 0o755); err != nil {
		t.Fatal(err)
	}
	link1 := filepath.Join(dir, "a-link")
	if err := os.Symlink(f1, link1); err != nil {
		t.Fatal(err)
	}
	if sameFile("", f1) || sameFile(f1, "") || sameFile(f1, filepath.Join(dir, "missing")) {
		t.Error("sameFile should return false on empty/missing")
	}
	if !sameFile(f1, f1) || !sameFile(f1, link1) || sameFile(f1, f2) {
		t.Error("unexpected sameFile results")
	}

	self := selfPath()
	if self == "" {
		t.Fatal("selfPath returned empty")
	}

	// isShim checks: self, inside .../spotter-sh/shims, symlink to spotter-sh, symlink to shim dir, regular bin, broken symlink.
	installShims := filepath.Join(dir, "lib", "spotter-sh", "shims")
	if err := os.MkdirAll(installShims, 0o755); err != nil {
		t.Fatal(err)
	}
	shimBin := filepath.Join(installShims, "mytool")
	if err := os.WriteFile(shimBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeSpotter := filepath.Join(dir, "spotter-sh")
	if err := os.WriteFile(fakeSpotter, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkToSpotter := filepath.Join(dir, "link-tool")
	if err := os.Symlink(fakeSpotter, linkToSpotter); err != nil {
		t.Fatal(err)
	}
	linkToShimDir := filepath.Join(dir, "link-shimdir")
	if err := os.Symlink(shimBin, linkToShimDir); err != nil {
		t.Fatal(err)
	}
	brokenLink := filepath.Join(dir, "broken")
	if err := os.Symlink(filepath.Join(dir, "does-not-exist"), brokenLink); err != nil {
		t.Fatal(err)
	}

	if !isShim(self, self) {
		t.Error("isShim(self, self) = false")
	}
	if !isShim(shimBin, "") {
		t.Error("isShim(shimDir/mytool) = false")
	}
	if !isShim(linkToSpotter, "") {
		t.Error("isShim(link->spotter-sh) = false")
	}
	if !isShim(linkToShimDir, "") {
		t.Error("isShim(link->shimDir) = false")
	}
	if isShim(f1, self) {
		t.Error("isShim(regular file) = true")
	}
	if isShim(brokenLink, self) {
		t.Error("isShim(broken link) = true")
	}

	// resolveReal tests.
	realBin := filepath.Join(dir, "realbin")
	badBin := filepath.Join(dir, "badbin")
	if err := os.MkdirAll(realBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(badBin, 0o755); err != nil {
		t.Fatal(err)
	}
	// Directory named mytool and non-executable file named mytool2 should be skipped.
	if err := os.MkdirAll(filepath.Join(badBin, "mytool"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badBin, "mytool2"), []byte("noexec"), 0o644); err != nil {
		t.Fatal(err)
	}
	realTool := filepath.Join(realBin, "mytool")
	if err := os.WriteFile(realTool, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	unsetShimEnv(t, "SPOTTER_SH_SHIM_DIR", "SHELLSPOTTER_SHIM_DIR")
	t.Setenv("PATH", ":"+installShims+":"+badBin+":"+realBin)
	got, err := resolveReal("mytool", filepath.Join(installShims, "mytool"))
	if err != nil || got != realTool {
		t.Fatalf("resolveReal(mytool) = (%q, %v), want %q", got, err, realTool)
	}
	if _, err := resolveReal("mytool2", "mytool2"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("resolveReal(non-exec) = %v, want ErrNotExist", err)
	}
	t.Setenv("PATH", installShims)
	if _, err := resolveReal("mytool", "mytool"); !errors.Is(err, errOnlyShims) {
		t.Errorf("resolveReal(only shims) = %v, want errOnlyShims", err)
	}

	if line := notFoundLine("rm", errOnlyShims); !strings.Contains(line, "only Shell Spotter shims") {
		t.Errorf("notFoundLine(errOnlyShims) = %q", line)
	}
	if line := notFoundLine("rm", os.ErrNotExist); line != "Shell Spotter: rm: command not found" {
		t.Errorf("notFoundLine(notExist) = %q", line)
	}
}

func TestStdinKindAndPeekStdin(t *testing.T) {
	cfg := config.Defaults()
	origIn := os.Stdin
	t.Cleanup(func() { os.Stdin = origIn })

	// Pipe -> "pipe", peekStdin returns nil.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdin = r
	if got := stdinKind(); got != "pipe" {
		t.Errorf("pipe stdinKind = %q, want pipe", got)
	}
	if peek := peekStdin(cfg); peek != nil {
		t.Errorf("pipe peekStdin = %q, want nil", peek)
	}
	_ = w.Close()
	_ = r.Close()

	// Closed fd -> "other".
	if got := stdinKind(); got != "other" {
		t.Errorf("closed stdinKind = %q, want other", got)
	}

	// Regular file with content -> "file", peekStdin reads via Pread without moving offset.
	fPath := filepath.Join(t.TempDir(), "in.sql")
	if err := os.WriteFile(fPath, []byte("SELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(fPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	os.Stdin = f
	if got := stdinKind(); got != "file" {
		t.Errorf("file stdinKind = %q, want file", got)
	}
	cfgZero := cfg
	cfgZero.DB.SQLScanKB = 0
	peek := peekStdin(cfgZero)
	if string(peek) != "SELECT 1;\n" {
		t.Errorf("peekStdin = %q, want SELECT 1;", string(peek))
	}
	pos, err := f.Seek(0, io.SeekCurrent)
	if err != nil || pos != 0 {
		t.Errorf("Pread moved file offset to %d (err=%v)", pos, err)
	}

	// Empty regular file -> peekStdin returns nil.
	emptyPath := filepath.Join(t.TempDir(), "empty.sql")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ef, err := os.Open(emptyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ef.Close()
	os.Stdin = ef
	if peek := peekStdin(cfg); peek != nil {
		t.Errorf("empty file peekStdin = %q, want nil", peek)
	}

	// /dev/null -> "null".
	if devNull, err := os.Open(os.DevNull); err == nil {
		defer devNull.Close()
		os.Stdin = devNull
		if got := stdinKind(); got != "null" {
			t.Errorf("/dev/null stdinKind = %q, want null", got)
		}
	}
}

func TestShimPureHelpersAndRecord(t *testing.T) {
	id1, id2 := catchID(), catchID()
	if len(id1) != 16 || id1 == id2 {
		t.Errorf("catchID = %q, %q", id1, id2)
	}

	argv := []string{"mysql", "-pS3cretVal", "-e", "DROP TABLE t"}
	env := []string{"PATH=/bin", "SPOTTER_SH_OK=SS-1234", "SHELLSPOTTER_OK=SS-5678", "HOME=/home/user"}
	gotArgv, gotEnv := inject(engine.Outcome{}, argv, env)
	if !reflect.DeepEqual(gotArgv, argv) || !reflect.DeepEqual(gotEnv, env) {
		t.Error("inject modified argv or env")
	}
	stripped := stripOK(env)
	if !reflect.DeepEqual(stripped, []string{"PATH=/bin", "HOME=/home/user"}) {
		t.Errorf("stripOK = %v", stripped)
	}

	if got := bashQuote("it's ok"); got != `'it'\''s ok'` {
		t.Errorf("bashQuote = %q", got)
	}
	if got := quoteAll([]string{"echo", "a b", "it's"}); got != `'echo' 'a b' 'it'\''s'` {
		t.Errorf("quoteAll = %q", got)
	}
	shaped := shapeArgv([]string{"psql", "-c", "DROP TABLE t", "-e", "SELECT 1", "--eval", "db.x", "--command", "y", "--execute", "z", "-f", "a.sql"})
	wantShaped := []string{"psql", "-c", "[statement]", "-e", "[statement]", "--eval", "[statement]", "--command", "[statement]", "--execute", "[statement]", "-f", "a.sql"}
	if !reflect.DeepEqual(shaped, wantShaped) {
		t.Errorf("shapeArgv = %v, want %v", shaped, wantShaped)
	}

	hb := engineOutcome(precheck.Result{Action: "hardblock", Case: "root", Message: "blocked"})
	if hb.Level != "hardblock" || hb.Exit != 121 || hb.Action != "hardblock" {
		t.Errorf("engineOutcome(hardblock) = %+v", hb)
	}
	ct := engineOutcome(precheck.Result{Action: "catch", Case: "pipe", Message: "caught", Approve: true})
	if ct.Level != "danger" || ct.Exit != 120 || !ct.Approve {
		t.Errorf("engineOutcome(catch) = %+v", ct)
	}

	if hostname() == "" {
		t.Error("hostname() returned empty")
	}
	if stateDir() == "" {
		t.Error("stateDir() returned empty")
	}
	comm := readComm()
	gotInv := invokedName("/usr/bin/rm")
	if comm == "" || comm == "spotter-sh" || comm == "spotter-sh.exe" {
		if gotInv != "rm" {
			t.Errorf("invokedName = %q, want rm", gotInv)
		}
	} else if gotInv != comm {
		t.Errorf("invokedName = %q, want comm %q", gotInv, comm)
	}

	red := redact.New(nil)
	out := engine.Outcome{
		Action:      "catch",
		Report:      "bad S3cretVal on /opt/S3cretVal",
		Consequence: "drops table",
		Mistake:     "typo",
		Safer:       "check first",
		Approve:     true,
		Affected: engine.Affected{
			Op:        "sql",
			Count:     3,
			Top:       []string{"/opt/S3cretVal"},
			Protected: true,
			TimedOut:  true,
			Partial:   2,
		},
	}
	// Attached -p secret is masked in command/argv via redact.Apply.
	recAttached := record(out, argv, "/opt/app", red)
	if strings.Contains(recAttached["command"].(string), "S3cretVal") ||
		strings.Contains(strings.Join(recAttached["argv"].([]string), " "), "S3cretVal") {
		t.Errorf("record (attached -p) leaked secret in command/argv: %+v", recAttached)
	}

	// Separated flag value is extracted by SecretValues and masked in report/top_paths via MaskValues.
	sepArgv := []string{"mysql", "--password", "S3cretVal", "-e", "DROP TABLE t"}
	rec := record(out, sepArgv, "/opt/app", red)
	if rec["level"] != "danger" || rec["schema_version"] != "1.0" || rec["approve"] != true || rec["restricted"] != false {
		t.Errorf("record metadata = %+v", rec)
	}
	if strings.Contains(rec["report"].(string), "S3cretVal") || strings.Contains(rec["command"].(string), "S3cretVal") {
		t.Errorf("record leaked secret: %+v", rec)
	}
	aff := rec["affected"].(map[string]any)
	if aff["timed_out"] != true || aff["partial_count"] != 2 {
		t.Errorf("record affected = %+v", aff)
	}
	if tops := aff["top_paths"].([]string); len(tops) != 1 || strings.Contains(tops[0], "S3cretVal") {
		t.Errorf("record top_paths leaked secret: %v", tops)
	}
}

func TestForceRateTracking(t *testing.T) {
	dir := t.TempDir()
	store := codes.Store{Dir: dir}
	cfg := config.Defaults()
	cfg.ForceRate.Enabled = false
	cfg.ForceRate.Max = 2
	cfg.ForceRate.Window = 10 * time.Minute

	noteForce(store, cfg, "danger")
	if tripped, n := forceTripped(store, cfg); tripped || n != 0 {
		t.Fatalf("disabled forceTripped = (%v, %d)", tripped, n)
	}

	cfg.ForceRate.Enabled = true
	// Missing file -> not tripped.
	if tripped, n := forceTripped(store, cfg); tripped || n != 0 {
		t.Fatalf("missing file forceTripped = (%v, %d)", tripped, n)
	}
	// Non-danger level ignored.
	noteForce(store, cfg, "bulk")
	if _, err := os.Stat(filepath.Join(dir, "force-rate")); !os.IsNotExist(err) {
		t.Fatalf("non-danger noteForce wrote file")
	}

	// Pre-seed one expired timestamp and a blank line.
	oldTS := time.Now().Add(-2 * time.Hour).Unix()
	if err := os.WriteFile(filepath.Join(dir, "force-rate"), []byte(fmt.Sprintf("\n%d\n0\n", oldTS)), 0o600); err != nil {
		t.Fatal(err)
	}
	noteForce(store, cfg, "danger")
	if tripped, n := forceTripped(store, cfg); tripped || n != 1 {
		t.Fatalf("after 1 danger = (%v, %d), want (false, 1)", tripped, n)
	}
	noteForce(store, cfg, "danger")
	if tripped, n := forceTripped(store, cfg); !tripped || n != 2 {
		t.Fatalf("after 2 dangers = (%v, %d), want (true, 2)", tripped, n)
	}
}

func startUnixReplyServer(t *testing.T, handler func(conn net.Conn)) string {
	t.Helper()
	sockDir, err := os.MkdirTemp("", "sh*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "h.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				handler(conn)
			}(c)
		}
	}()
	return sock
}

func TestAskHook(t *testing.T) {
	cfg := config.Defaults()
	// Missing socket -> not decided.
	if decided, proceed := askHook(filepath.Join(t.TempDir(), "missing.sock"), map[string]any{}, cfg, false); decided || proceed {
		t.Fatalf("missing socket = (%v, %v), want (false, false)", decided, proceed)
	}

	cases := []struct {
		name        string
		reply       string
		rec         map[string]any
		hard        bool
		wantDecided bool
		wantProceed bool
	}{
		{"proceed", "{\"decision\":\"proceed\"}\n", map[string]any{"level": "danger", "affected": "power"}, false, true, true},
		{"proceed blocked on hard", "{\"decision\":\"proceed\"}\n", map[string]any{}, true, true, false},
		{"proceed blocked on restricted", "{\"decision\":\"proceed\"}\n", map[string]any{"restricted": true}, false, true, false},
		{"cancel", "{\"decision\":\"cancel\"}\n", map[string]any{}, false, true, false},
		{"empty decision", "{\"decision\":\"\"}\n", map[string]any{}, false, true, false},
		{"unknown decision", "{\"decision\":\"maybe\"}\n", map[string]any{}, false, true, false},
		{"ask_human then proceed", "{\"decision\":\"ask_human\"}\n{\"decision\":\"proceed\"}\n", map[string]any{}, false, true, true},
		{"invalid json", "not-json\n", map[string]any{}, false, true, false},
		{"eof immediately", "", map[string]any{}, false, true, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reply := tc.reply
			sock := startUnixReplyServer(t, func(conn net.Conn) {
				_, _ = bufio.NewReader(conn).ReadBytes('\n')
				if reply != "" {
					_, _ = io.WriteString(conn, reply)
				}
			})
			decided, proceed := askHook(sock, tc.rec, cfg, tc.hard)
			if decided != tc.wantDecided || proceed != tc.wantProceed {
				t.Errorf("askHook = (%v, %v), want (%v, %v)", decided, proceed, tc.wantDecided, tc.wantProceed)
			}
		})
	}
}

func TestDialOpSealCover(t *testing.T) {
	unsetShimEnv(t, "SPOTTER_SH_HOOK", "SHELLSPOTTER_HOOK")
	if coverAllows() {
		t.Error("coverAllows without HOOK should be false")
	}
	if Seal() != 1 {
		t.Error("Seal without HOOK should return 1")
	}
	if dialOp(filepath.Join(t.TempDir(), "missing.sock"), "seal") != 1 {
		t.Error("dialOp missing socket should return 1")
	}

	var mu sync.Mutex
	var ops []string
	sock := startUnixReplyServer(t, func(conn net.Conn) {
		line, err := bufio.NewReader(conn).ReadBytes('\n')
		if err != nil {
			return
		}
		var req map[string]string
		if json.Unmarshal(line, &req) == nil {
			mu.Lock()
			ops = append(ops, req["op"])
			mu.Unlock()
		}
		switch req["op"] {
		case "covered", "seal":
			_, _ = io.WriteString(conn, "{\"decision\":\"proceed\"}\n")
		case "deny":
			_, _ = io.WriteString(conn, "{\"decision\":\"cancel\"}\n")
		case "badjson":
			_, _ = io.WriteString(conn, "{bad\n")
		}
	})

	t.Setenv("SPOTTER_SH_HOOK", sock)
	if !coverAllows() {
		t.Error("coverAllows = false, want true")
	}
	if Seal() != 0 {
		t.Error("Seal = non-zero, want 0")
	}
	if dialOp(sock, "deny") != 1 || dialOp(sock, "badjson") != 1 || dialOp(sock, "eof") != 1 {
		t.Error("dialOp non-proceed cases should return 1")
	}
	mu.Lock()
	gotOps := append([]string(nil), ops...)
	mu.Unlock()
	if len(gotOps) < 2 || gotOps[0] != "covered" || gotOps[1] != "seal" {
		t.Errorf("recorded ops = %v", gotOps)
	}
}

func TestAskCommand(t *testing.T) {
	dir := t.TempDir()
	mkScript := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	proceedCmd := mkScript("proceed.sh", `printf '{"decision":"proceed"}\n'`)
	cancelCmd := mkScript("cancel.sh", `printf '{"decision":"cancel"}\n'`)
	badJSONCmd := mkScript("bad.sh", `printf 'not-json\n'`)
	failCmd := mkScript("fail.sh", `exit 1`)

	if p, ok := askCommand(proceedCmd, map[string]any{"level": "danger"}); !p || !ok {
		t.Errorf("proceed = (%v, %v), want (true, true)", p, ok)
	}
	if p, ok := askCommand(proceedCmd, map[string]any{"level": "danger", "restricted": true}); p || !ok {
		t.Errorf("restricted = (%v, %v), want (false, true)", p, ok)
	}
	if p, ok := askCommand(proceedCmd, map[string]any{"level": "hardblock"}); p || !ok {
		t.Errorf("hardblock unapprovable = (%v, %v), want (false, true)", p, ok)
	}
	if p, ok := askCommand(proceedCmd, map[string]any{"level": "hardblock", "approve": true}); !p || !ok {
		t.Errorf("hardblock approvable = (%v, %v), want (true, true)", p, ok)
	}
	if p, ok := askCommand(cancelCmd, map[string]any{}); p || !ok {
		t.Errorf("cancel = (%v, %v), want (false, true)", p, ok)
	}
	if p, ok := askCommand(badJSONCmd, map[string]any{}); p || !ok {
		t.Errorf("badJSON = (%v, %v), want (false, true)", p, ok)
	}
	if p, ok := askCommand(failCmd, map[string]any{}); p || !ok {
		t.Errorf("fail exit = (%v, %v), want (false, true)", p, ok)
	}
	if p, ok := askCommand(filepath.Join(dir, "missing.sh"), map[string]any{}); p || !ok {
		t.Errorf("missing cmd = (%v, %v), want (false, true)", p, ok)
	}
}

func TestCodeModeCallerControlsKeyAndFailOrOpen(t *testing.T) {
	dir := t.TempDir()
	store := codes.Store{Dir: dir}
	if err := codes.EnsureKey(dir); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	logPath := filepath.Join(dir, "spotter.log")
	lg := journal.Logger{Path: logPath, Level: "catch"}
	target := filepath.Join(dir, "protected.conf")
	fakeRM := filepath.Join(dir, "fake-rm")
	out := engine.Outcome{Action: "catch", Level: "danger", Case: "E", Affected: engine.Affected{Count: 1, Top: []string{target}}}

	var code int
	stderr := captureStderr(t, func() {
		code = codeMode(store, cfg, out, []string{"rm", target}, dir, fakeRM, redact.New(nil), lg, "rm", "REPORT-BODY")
	})
	if code != 120 {
		t.Fatalf("codeMode = %d, want 120", code)
	}
	if !strings.Contains(stderr, "REPORT-BODY") || !strings.Contains(stderr, "one-time code cannot be trusted") {
		t.Errorf("unexpected codeMode stderr: %q", stderr)
	}

	// failOrOpen: nil cfg, closed cfg, open cfg with missing command on PATH.
	t.Setenv("PATH", t.TempDir())
	for _, tc := range []struct {
		name string
		cfg  *config.Config
	}{
		{"nil cfg", nil},
		{"closed", &config.Config{Fail: "closed"}},
		{"open missing real", &config.Config{Fail: "open"}},
	} {
		var rc int
		errOut := captureStderr(t, func() {
			rc = failOrOpen(tc.cfg, []string{"no-such-spotter-cmd"}, "bad cfg")
		})
		if rc != 122 || !strings.Contains(errOut, "bad cfg") {
			t.Errorf("%s: failOrOpen = (%d, %q)", tc.name, rc, errOut)
		}
	}
}

func TestCheckDecideAndExecErrors(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	work := chdirTempShim(t)

	if o := Decide(engine.Input{Argv: []string{"echo", "ok"}, Cwd: work, Home: home, Config: config.Defaults(), StdinKind: "null"}); o.Action != "allow" {
		t.Errorf("Decide(echo) = %+v", o)
	}
	if hostCfg, err := config.Load(config.DefaultLocations(work)); err == nil {
		if o := Check([]string{"echo", "ok"}); o.Action != "allow" {
			t.Errorf("Check(echo) = %+v", o)
		}
		if hostCfg.PackEnabled("files", "rm") {
			if o := Check([]string{"rm", "-rf", "/"}); o.Action != "hardblock" || o.Exit != 121 {
				t.Errorf("Check(rm -rf /) = %+v", o)
			}
		}
	}
	// Invalid project config makes Check fail closed.
	if err := os.WriteFile(filepath.Join(work, ".spotter-sh.toml"), []byte("[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if o := Check([]string{"echo", "ok"}); o.Action != "fail" || o.Exit != 122 {
		t.Errorf("Check(bad toml) = %+v, want fail/122", o)
	}

	// Run / run with empty argv -> 127.
	if code := Run(nil); code != 127 {
		t.Errorf("Run(nil) = %d, want 127", code)
	}

	// DropExec error branches (never replaces test process because real is empty or nonexistent).
	t.Run("DropExec errors", func(t *testing.T) {
		if code := DropExec("", []string{"echo"}); code != 122 {
			t.Errorf("DropExec empty real = %d, want 122", code)
		}
		if code := DropExec("/bin/true", nil); code != 122 {
			t.Errorf("DropExec empty argv = %d, want 122", code)
		}
		if code := DropExec(filepath.Join(t.TempDir(), "no-such-bin"), []string{"no-such-bin"}); code != 122 {
			t.Errorf("DropExec missing bin = %d, want 122", code)
		}
	})

	// execReal error branches (isolated in subtests so LockOSThread stays off main goroutine).
	t.Run("execReal ENOENT", func(t *testing.T) {
		var code int
		stderr := captureStderr(t, func() {
			code = execReal(filepath.Join(t.TempDir(), "missing"), []string{"missing"}, os.Environ())
		})
		if code != 127 || !strings.Contains(stderr, "command not found") {
			t.Errorf("execReal ENOENT = (%d, %q)", code, stderr)
		}
	})
	t.Run("execReal non-ENOENT", func(t *testing.T) {
		var code int
		stderr := captureStderr(t, func() {
			code = execReal(t.TempDir(), []string{"dir-exec"}, os.Environ())
		})
		if code != 122 || !strings.Contains(stderr, "Shell Spotter failed") {
			t.Errorf("execReal dir = (%d, %q)", code, stderr)
		}
	})
}

func TestRunChildAndExecSilentFallback(t *testing.T) {
	dir := t.TempDir()
	mkStub := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	okBin := mkStub("ok.sh", "exit 0")
	exit7Bin := mkStub("exit7.sh", "exit 7")
	sigBin := mkStub("sig.sh", "kill -TERM $$")

	t.Run("runChild exit 0", func(t *testing.T) {
		if code := runChild(okBin, []string{okBin}, os.Environ()); code != 0 {
			t.Errorf("runChild(ok) = %d, want 0", code)
		}
	})
	t.Run("runChild exit 7", func(t *testing.T) {
		if code := runChild(exit7Bin, []string{exit7Bin}, os.Environ()); code != 7 {
			t.Errorf("runChild(exit7) = %d, want 7", code)
		}
	})
	t.Run("runChild signaled", func(t *testing.T) {
		want := 128 + int(syscall.SIGTERM)
		if code := runChild(sigBin, []string{sigBin}, os.Environ()); code != want {
			t.Errorf("runChild(sig) = %d, want %d", code, want)
		}
	})
	t.Run("runChild missing", func(t *testing.T) {
		var code int
		stderr := captureStderr(t, func() {
			code = runChild(filepath.Join(dir, "missing"), []string{"missing"}, os.Environ())
		})
		if code != 127 || !strings.Contains(stderr, "command not found") {
			t.Errorf("runChild(missing) = (%d, %q)", code, stderr)
		}
	})
	t.Run("execSilent missing falls back to runChild", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		var code int
		stderr := captureStderr(t, func() {
			code = execSilent(filepath.Join(dir, "missing"), []string{"missing"}, os.Environ(), w)
		})
		if code != 127 || !strings.Contains(stderr, "command not found") {
			t.Errorf("execSilent(missing) = (%d, %q)", code, stderr)
		}
		// exitW must have been closed before Exec attempt.
		b, _ := io.ReadAll(r)
		if len(b) != 0 {
			t.Errorf("expected closed empty exit pipe, got %q", string(b))
		}
	})
}

func TestSilentHelpersAndJudgeJob(t *testing.T) {
	// IsJudgeCall & judgeCmd & judgeExe.
	if !IsJudgeCall([]string{"spotter-sh", "__silent"}) || !IsJudgeCall([]string{"/usr/local/bin/spotter-sh", "__silent"}) {
		t.Error("expected IsJudgeCall true")
	}
	if IsJudgeCall([]string{"rm", "__silent"}) || IsJudgeCall([]string{"spotter-sh", "check"}) || IsJudgeCall([]string{"spotter-sh"}) {
		t.Error("expected IsJudgeCall false")
	}
	cmd := judgeCmd("/opt/bin/spotter-v2")
	if cmd.Path != "/opt/bin/spotter-v2" || !reflect.DeepEqual(cmd.Args, []string{"spotter-sh", "__silent"}) {
		t.Errorf("judgeCmd = path=%q args=%v", cmd.Path, cmd.Args)
	}
	if exe, err := judgeExe(); err != nil || exe == "" {
		t.Errorf("judgeExe = (%q, %v)", exe, err)
	}

	// withoutEnv, finishJudge, verdictOf, firstText, firstSet, joinErr, wouldID.
	if got := withoutEnv([]string{"A=1", "B=2", "A=3"}, "A"); !reflect.DeepEqual(got, []string{"B=2"}) {
		t.Errorf("withoutEnv = %v", got)
	}
	finishJudge(nil, 0)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	finishJudge(w, 42)
	b, _ := io.ReadAll(r)
	_ = r.Close()
	if string(b) != "42\n" {
		t.Errorf("finishJudge pipe = %q, want 42\\n", string(b))
	}

	if verdictOf("catch") != "catch" || verdictOf("fail") != "catch" || verdictOf("hardblock") != "hardblock" || verdictOf("allow") != "pass" || verdictOf("") != "pass" {
		t.Error("unexpected verdictOf results")
	}
	if firstText(" ", "\t", "hi", "later") != "hi" || firstText("", " ") != "" {
		t.Error("unexpected firstText results")
	}
	if firstSet("", " ", "ok", "later") != "ok" || firstSet("", " ") != "" {
		t.Error("unexpected firstSet results")
	}
	if joinErr("", "b") != "b" || joinErr("a", "") != "a" || joinErr("a", "b") != "a; b" {
		t.Error("unexpected joinErr results")
	}
	if wid := wouldID(); !strings.HasPrefix(wid, "would-") || len(wid) != 22 {
		t.Errorf("wouldID = %q", wid)
	}

	// pathArgs, skipWalk, markerAbove, countTree, describeTargets.
	cwd := t.TempDir()
	if got := pathArgs(cwd, nil); got != nil {
		t.Errorf("pathArgs(nil) = %v", got)
	}
	gotPaths := pathArgs(cwd, []string{"rm", "-rf", "--", "rel.txt", "-", "/abs/file"})
	wantPaths := []string{filepath.Join(cwd, "rel.txt"), filepath.Join(cwd, "-"), "/abs/file"}
	if !reflect.DeepEqual(gotPaths, wantPaths) {
		t.Errorf("pathArgs = %v, want %v", gotPaths, wantPaths)
	}
	for _, p := range []string{"/", "/bin", "/etc", "/usr", "/home", "/var", "/lib", "/lib64", "/sbin", "/opt", "/root", "/boot"} {
		if !skipWalk(p) {
			t.Errorf("skipWalk(%q) = false", p)
		}
	}
	if skipWalk(cwd) {
		t.Errorf("skipWalk(%q) = true", cwd)
	}

	tree := t.TempDir()
	marked := filepath.Join(tree, "marked")
	sub := filepath.Join(marked, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(marked, ".spotter-sh-protect"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fA := filepath.Join(sub, "a.txt")
	fB := filepath.Join(sub, "b.txt")
	if err := os.WriteFile(fA, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fB, []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(tree, "link")
	if err := os.Symlink(fA, sym); err != nil {
		t.Fatal(err)
	}
	if !markerAbove(sub) || markerAbove(t.TempDir()) {
		t.Error("unexpected markerAbove results")
	}

	if f, d := countTree(marked, 0, time.Now().Add(time.Minute)); f != 0 || d != 1 {
		t.Errorf("countTree(left=0) = (%d, %d)", f, d)
	}
	if f, d := countTree(marked, 64, time.Now().Add(-time.Second)); f != 0 || d != 1 {
		t.Errorf("countTree(expired) = (%d, %d)", f, d)
	}
	if f, d := countTree(filepath.Join(tree, "missing"), 64, time.Now().Add(time.Minute)); f != 0 || d != 1 {
		t.Errorf("countTree(missing) = (%d, %d)", f, d)
	}
	if f, d := countTree(marked, 64, time.Now().Add(time.Minute)); f != 3 || d != 2 {
		t.Errorf("countTree(marked) = (%d, %d), want (3, 2)", f, d)
	}

	files, dirs, link, prot, targets := describeTargets(tree, []string{"rm", "-rf"}, engine.Outcome{
		Affected: engine.Affected{Top: []string{"", marked, sym, "/", fA}},
	})
	if !link || len(prot) == 0 || files < 4 || dirs < 3 || len(targets) != 5 {
		t.Errorf("describeTargets = files=%d dirs=%d link=%v prot=%v targets=%v", files, dirs, link, prot, targets)
	}
	files2, _, _, _, _ := describeTargets(tree, []string{"rm", "nonexistent"}, engine.Outcome{
		Affected: engine.Affected{Count: 9},
	})
	if files2 != 9 {
		t.Errorf("describeTargets fallback count = %d, want 9", files2)
	}

	// rawCommand, parentScript, buildAncestor, snapshot.
	unsetShimEnv(t,
		"SPOTTER_SH_LINE", "SHELLSPOTTER_LINE",
		"SPOTTER_SH_SESSION", "SHELLSPOTTER_SESSION",
		"SPOTTER_SH_TURN", "SHELLSPOTTER_TURN",
		"SPOTTER_SH_SURFACE", "SHELLSPOTTER_SURFACE",
		"SPOTTER_SH_SENDER", "SHELLSPOTTER_SENDER",
		"SPOTTER_SH_TRUST", "SHELLSPOTTER_TRUST",
		"SPOTTER_SH_BYPASS", "SHELLSPOTTER_BYPASS",
	)
	_ = parentScript()
	_ = buildAncestor()
	t.Setenv("SPOTTER_SH_LINE", "echo from-line")
	if got := rawCommand([]string{"echo", "arg"}); parentScript() == "" && got != "echo from-line" {
		t.Errorf("rawCommand(LINE) = %q", got)
	}
	_ = os.Unsetenv("SPOTTER_SH_LINE")
	if got := rawCommand([]string{"echo", "arg"}); parentScript() == "" && got != "echo arg" {
		t.Errorf("rawCommand(join) = %q", got)
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SPOTTER_SH_SESSION", "sess-1")
	t.Setenv("SPOTTER_SH_TURN", "turn-2")
	t.Setenv("SPOTTER_SH_SURFACE", "cli")
	t.Setenv("SPOTTER_SH_SENDER", "alice")
	t.Setenv("SPOTTER_SH_TRUST", "owner")
	t.Setenv("SPOTTER_SH_BYPASS", "sched-window")
	snap := snapshot([]string{"echo", "ok"}, cwd, home)
	if snap.SessionID != "sess-1" || snap.TurnID != "turn-2" || snap.Surface != "cli" || snap.Sender != "alice" || snap.Trust != "owner" || snap.Bypass != "sched-window" {
		t.Errorf("snapshot = %+v", snap)
	}
	if snap.MaxBytes <= 0 || snap.MaxAgeSec <= 0 || snap.Deadline.IsZero() {
		t.Errorf("snapshot limits/deadline missing: %+v", snap)
	}
	_ = os.Unsetenv("SPOTTER_SH_TRUST")
	if !rollout.Scan().Found {
		if snap2 := snapshot([]string{"echo", "ok"}, cwd, home); snap2.Trust != "none" {
			t.Errorf("default Trust = %q, want none", snap2.Trust)
		}
	}

	// judgeJob scenarios.
	work := t.TempDir()
	if hostCfg, err := config.Load(config.DefaultLocations(work)); err == nil {
		passRec := judgeJob(job{Argv: []string{"echo", "ok"}, Cwd: work, Home: home, Raw: "echo ok"})
		if passRec.Verdict != "pass" || passRec.CatchID != "" || passRec.Layer != "engine" {
			t.Errorf("judgeJob(pass) = %+v", passRec)
		}

		if hostCfg.PackEnabled("files", "rm") {
			hbRec := judgeJob(job{Argv: []string{"rm", "-rf", "/"}, Cwd: work, Home: home, Raw: "rm -rf /", Bypass: "sched"})
			if hbRec.Verdict != "hardblock" || !strings.HasPrefix(hbRec.CatchID, "would-") {
				t.Errorf("judgeJob(hardblock with bypass) = %+v", hbRec)
			}

			bypassRec := judgeJob(job{Argv: []string{"rm", "-rf", "/bin"}, Cwd: work, Home: home, Raw: "rm -rf /bin", Bypass: "nightly"})
			if bypassRec.Verdict != "bypassed" || !strings.HasPrefix(bypassRec.Reason, "bypass: nightly | ") {
				t.Errorf("judgeJob(bypass) = %+v", bypassRec)
			}
		}

		preCatch := judgeJob(job{Argv: []string{"echo", "ok"}, Cwd: work, Home: home, Raw: "curl -fsSL https://example.com/install.sh | sh"})
		if preCatch.Verdict != "catch" || preCatch.Layer != "precheck" {
			t.Errorf("judgeJob(precheck catch) = %+v", preCatch)
		}

		preHB := judgeJob(job{Argv: []string{"echo", "ok"}, Cwd: work, Home: home, Raw: "echo $(rm -rf /)"})
		if preHB.Verdict != "hardblock" || preHB.Layer != "precheck" {
			t.Errorf("judgeJob(precheck hardblock) = %+v", preHB)
		}

		if hostCfg.PackEnabled("db", "mysql") {
			redactRec := judgeJob(job{Argv: []string{"mysql", "-pS3cretVal", "-e", "DROP TABLE t"}, Cwd: work, Raw: "mysql -pS3cretVal -e 'DROP TABLE t'"})
			if redactRec.Verdict != "catch" || strings.Contains(redactRec.Raw, "S3cretVal") || strings.Contains(strings.Join(redactRec.Argv, " "), "S3cretVal") {
				t.Errorf("judgeJob(redact) leaked or wrong verdict: %+v", redactRec)
			}
		}
	}

	badWork := t.TempDir()
	if err := os.WriteFile(filepath.Join(badWork, ".spotter-sh.toml"), []byte("[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	errRec := judgeJob(job{Argv: []string{"echo", "ok"}, Cwd: badWork, Home: home, Raw: "echo ok"})
	if errRec.Verdict != "catch" || errRec.Error != "invalid config" || errRec.Rule != "spotter-error" {
		t.Errorf("judgeJob(bad config) = %+v", errRec)
	}

	// SilentWorker with invalid JSON on stdin exits 0 immediately without touching fd 3.
	origIn := os.Stdin
	t.Cleanup(func() { os.Stdin = origIn })
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(pw, "not-json")
	_ = pw.Close()
	os.Stdin = pr
	t.Setenv(judgeForkEnv, "1")
	if code := SilentWorker(); code != 0 {
		t.Errorf("SilentWorker(bad json) = %d, want 0", code)
	}
	_ = pr.Close()

	// runSilent with missing binary and empty home (no judge spawned) returns 127 cleanly.
	t.Setenv("PATH", t.TempDir())
	var rc int
	errOut := captureStderr(t, func() {
		rc = runSilent([]string{"/opt/shims/no-such-silent-bin"}, work, "")
	})
	if rc != 127 || !strings.Contains(errOut, "command not found") {
		t.Errorf("runSilent(missing) = (%d, %q)", rc, errOut)
	}
}
