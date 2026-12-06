// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gtwy/spotter-sh"
	"github.com/gtwy/spotter-sh/internal/codes"
	"github.com/gtwy/spotter-sh/internal/config"
	"github.com/gtwy/spotter-sh/internal/journal"
	"github.com/gtwy/spotter-sh/internal/precheck"
	"github.com/gtwy/spotter-sh/internal/rollout"
	"github.com/gtwy/spotter-sh/internal/silentlog"
)

func TestMain(m *testing.M) {
	if childBin := os.Getenv("SPOTTER_SH_TEST_CHILD_BIN"); childBin != "" {
		cmd := exec.Command(childBin, os.Args[1:]...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		// Keep this process alive as the sealed host ancestor while the child runs.
		env := make([]string, 0, len(os.Environ()))
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "SPOTTER_SH_TEST_CHILD_BIN=") {
				continue
			}
			env = append(env, kv)
		}
		cmd.Env = env
		if err := cmd.Run(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				os.Exit(ee.ExitCode())
			}
			os.Exit(1)
		}
		os.Exit(0)
	}
	if os.Getenv("SPOTTER_SH_TEST_DISPATCH") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func captureOutput(t *testing.T, fn func() int) (int, string, string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = outR.Close()
		_ = outW.Close()
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = outW, errW

	var outBuf, errBuf bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&outBuf, outR)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&errBuf, errR)
	}()

	code := func() int {
		defer func() {
			os.Stdout, os.Stderr = oldOut, oldErr
			_ = outW.Close()
			_ = errW.Close()
		}()
		return fn()
	}()
	wg.Wait()
	_ = outR.Close()
	_ = errR.Close()
	return code, outBuf.String(), errBuf.String()
}

func isolateExeStamp(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}
	stamp := exe + ".state"
	oldBytes, readErr := os.ReadFile(stamp)
	var oldPerm os.FileMode
	if st, err := os.Stat(stamp); err == nil {
		oldPerm = st.Mode().Perm()
	}
	t.Cleanup(func() {
		if readErr == nil {
			_ = os.WriteFile(stamp, oldBytes, oldPerm)
		} else {
			_ = os.Remove(stamp)
		}
	})
	return exe
}

func chdirTemp(t *testing.T) string {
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

func makeFakeBin(t *testing.T, names ...string) string {
	t.Helper()
	bin := t.TempDir()
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return bin
}

func TestUsageAndSpotterName(t *testing.T) {
	_, _, stderr := captureOutput(t, func() int {
		usage()
		return 0
	})
	if !strings.Contains(stderr, spottersh.Version) || !strings.Contains(stderr, "usage: spotter-sh") {
		t.Fatalf("unexpected usage output: %q", stderr)
	}

	cases := []struct {
		arg  string
		want bool
	}{
		{"spotter-sh", true},
		{"/usr/local/bin/spotter-sh", true},
		{"spotter-sh.exe", true},
		{"/usr/bin/rm", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := spotterName(tc.arg); got != tc.want {
			t.Errorf("spotterName(%q) = %v, want %v", tc.arg, got, tc.want)
		}
	}
}

func TestCmdPrecheck(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	chdirTemp(t)

	// Adapter modes.
	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
	}{
		{"claude allow", []string{"--adapter", "claude", "--", "echo", "ok"}, 0, `"permissionDecision":"allow"`},
		{"cursor deny equals", []string{"--adapter=cursor", "--", "rm", "-rf", "/"}, 2, `"permission":"deny"`},
		{"codex ask", []string{"--adapter", "codex", "--", "rm", "-rf", "/bin"}, 0, `"decision":"ask"`},
		{"generic deny", []string{"--adapter", "generic", "--", "rm", "-rf", "/"}, 121, "Shell Spotter"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, _ := captureOutput(t, func() int { return cmdPrecheck(tc.args) })
			if code != tc.wantCode {
				t.Errorf("exit = %d, want %d (stdout=%q)", code, tc.wantCode, stdout)
			}
			if !strings.Contains(stdout, tc.wantOut) {
				t.Errorf("stdout = %q, want substring %q", stdout, tc.wantOut)
			}
		})
	}

	// Empty args reads command from stdin; closed stdin returns 122.
	t.Run("stdin fallback", func(t *testing.T) {
		oldIn := os.Stdin
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdin = r
		defer func() {
			os.Stdin = oldIn
			_ = r.Close()
		}()
		_, _ = io.WriteString(w, "rm -rf /\n")
		_ = w.Close()

		code, stdout, _ := captureOutput(t, func() int { return cmdPrecheck([]string{"--adapter", "claude"}) })
		if code != 2 || !strings.Contains(stdout, `"deny"`) {
			t.Fatalf("stdin precheck -> code=%d stdout=%q", code, stdout)
		}
	})

	t.Run("stdin read error returns 122", func(t *testing.T) {
		oldIn := os.Stdin
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
		_ = r.Close()
		os.Stdin = r
		defer func() { os.Stdin = oldIn }()

		code, _, _ := captureOutput(t, func() int { return cmdPrecheck(nil) })
		if code != 122 {
			t.Fatalf("closed stdin precheck exit = %d, want 122", code)
		}
	})

	// Enforced mode (no adapter).
	t.Run("enforce mode", func(t *testing.T) {
		if rollout.Scan().Found && rollout.HostMode() != "enforce" {
			t.Skip("sealed ancestor host forces silent mode")
		}
		t.Setenv("SPOTTER_SH_MODE", "enforce")
		code, _, stderr := captureOutput(t, func() int { return cmdPrecheck([]string{"--", "echo", "ok"}) })
		if code != 0 || stderr != "" {
			t.Errorf("allow -> code=%d stderr=%q", code, stderr)
		}
		code, _, stderr = captureOutput(t, func() int { return cmdPrecheck([]string{"--", "rm", "-rf", "/bin"}) })
		if code != 120 || stderr == "" {
			t.Errorf("catch -> code=%d stderr=%q", code, stderr)
		}
		code, _, stderr = captureOutput(t, func() int { return cmdPrecheck([]string{"--", "rm", "-rf", "/"}) })
		if code != 121 || stderr == "" {
			t.Errorf("hardblock -> code=%d stderr=%q", code, stderr)
		}
	})

	// Silent mode returns 0 and logs records under temp HOME.
	t.Run("silent mode and writeSilentPrecheck", func(t *testing.T) {
		if rollout.HostMode() == "enforce" {
			t.Skip("sealed ancestor host forces enforce mode")
		}
		silentHome := t.TempDir()
		t.Setenv("HOME", silentHome)
		t.Setenv("SPOTTER_SH_MODE", "silent")

		cwd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(config.DefaultLocations(cwd))
		if err != nil {
			t.Skipf("host config failed to load: %v", err)
		}
		cleanHome := filepath.Clean(silentHome) + string(os.PathSeparator)
		cleanSilent := filepath.Clean(cfg.Log.SilentPath)
		if !strings.HasPrefix(cleanSilent, cleanHome) {
			t.Skipf("system config sets log.silent_path outside temp HOME: %s", cleanSilent)
		}

		for _, cmd := range []string{"echo ok", "rm -rf /bin", "rm -rf /"} {
			code, _, stderr := captureOutput(t, func() int { return cmdPrecheck([]string{"--", cmd}) })
			if code != 0 || stderr != "" {
				t.Errorf("silent %q -> code=%d stderr=%q", cmd, code, stderr)
			}
		}

		// Exercise writeSilentPrecheck directly across all three actions.
		if err := writeSilentPrecheck("echo direct", precheck.Result{Action: "allow"}); err != nil {
			t.Errorf("writeSilentPrecheck(allow): %v", err)
		}
		if err := writeSilentPrecheck("rm -rf /bin", precheck.Result{Action: "catch", Case: "dir", Message: "msg"}); err != nil {
			t.Errorf("writeSilentPrecheck(catch): %v", err)
		}
		if err := writeSilentPrecheck("rm -rf /", precheck.Result{Action: "hardblock", Case: "root", Message: "msg"}); err != nil {
			t.Errorf("writeSilentPrecheck(hardblock): %v", err)
		}

		recs, err := silentlog.Read(cfg.Log.SilentPath, time.Time{})
		if err != nil {
			t.Fatalf("silentlog.Read(%s): %v", cfg.Log.SilentPath, err)
		}
		if len(recs) != 6 {
			t.Fatalf("silent records = %d, want 6", len(recs))
		}
		verdicts := map[string]int{}
		for _, r := range recs {
			verdicts[r.Verdict]++
		}
		if verdicts["pass"] != 2 || verdicts["catch"] != 2 || verdicts["hardblock"] != 2 {
			t.Fatalf("unexpected silent verdicts: %v", verdicts)
		}
	})
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestCmdNoteTool(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "tool.jsonl")
	t.Setenv("SPOTTER_SH_SILENT_LOG", logPath)
	t.Setenv("HOME", t.TempDir())

	// Empty stdin and error reader return 0 without writing.
	if code := cmdNoteTool([]string{"--kind", "aws-ssm"}, strings.NewReader("   \n")); code != 0 {
		t.Fatalf("empty stdin code = %d, want 0", code)
	}
	if code := cmdNoteTool([]string{"--kind"}, errReader{}); code != 0 {
		t.Fatalf("errReader code = %d, want 0", code)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("expected no log written on empty/error stdin, err=%v", err)
	}

	args := []string{
		"--kind", "aws-ssm",
		"--target", "i-0123456789abcdef0",
		"--shell", "sh",
		"--surface", "cli",
		"--session", "sess-1",
		"--sender", "user",
		"--trust", "owner",
	}
	if code := cmdNoteTool(args, strings.NewReader("sudo reboot\n")); code != 0 {
		t.Fatalf("cmdNoteTool code = %d, want 0", code)
	}
	recs, err := silentlog.Read(logPath, time.Time{})
	if err != nil || len(recs) != 1 {
		t.Fatalf("read tool log: len=%d err=%v", len(recs), err)
	}
	r := recs[0]
	if r.Verdict != "catch" || r.Layer != "tool" || r.SessionID != "sess-1" || r.Surface != "cli" || r.Sender != "user" || r.Trust != "owner" {
		t.Fatalf("unexpected note-tool record: %+v", r)
	}
}

func TestCmdCheck(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	chdirTemp(t)

	for _, args := range [][]string{nil, {"--"}} {
		code, _, stderr := captureOutput(t, func() int { return cmdCheck(args) })
		if code != 2 || !strings.Contains(stderr, "usage: spotter-sh check") {
			t.Errorf("cmdCheck(%v) = (%d, %q), want (2, usage)", args, code, stderr)
		}
	}

	code, _, _ := captureOutput(t, func() int { return cmdCheck([]string{"--", "echo", "hi"}) })
	if code != 0 {
		t.Errorf("cmdCheck(echo hi) = %d, want 0", code)
	}

	code, _, stderr := captureOutput(t, func() int { return cmdCheck([]string{"--", "rm", "-rf", "/"}) })
	if code != 121 || stderr == "" {
		t.Errorf("cmdCheck(rm -rf /) = (%d, %q), want (121, non-empty stderr)", code, stderr)
	}
}

func TestCmdExplain(t *testing.T) {
	code, stdout, _ := captureOutput(t, func() int { return cmdExplain(nil) })
	if code != 0 || !strings.Contains(stdout, "Case A") || !strings.Contains(stdout, "Case F") {
		t.Fatalf("cmdExplain(nil) = (%d, %q)", code, stdout)
	}
	code, stdout, _ = captureOutput(t, func() int { return cmdExplain([]string{"b"}) })
	if code != 0 || !strings.Contains(stdout, "Case B") || strings.Contains(stdout, "Case A") {
		t.Fatalf("cmdExplain(b) = (%d, %q)", code, stdout)
	}
	code, _, stderr := captureOutput(t, func() int { return cmdExplain([]string{"Z"}) })
	if code != 2 || !strings.Contains(stderr, "unknown case") {
		t.Fatalf("cmdExplain(Z) = (%d, %q)", code, stderr)
	}
}

func TestCmdInstallUninstallAndPublishUserKey(t *testing.T) {
	isolateExeStamp(t)
	home := t.TempDir()
	fakeBin := makeFakeBin(t, "rm", "git")
	t.Setenv("HOME", home)
	t.Setenv("PATH", fakeBin)

	code, stdout, stderr := captureOutput(t, func() int { return cmdInstall([]string{"--user"}) })
	if code != 0 {
		t.Fatalf("cmdInstall --user failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "installed 2 shims") || !strings.Contains(stdout, "key: mode 0600") {
		t.Fatalf("unexpected install output: %q", stdout)
	}

	shimDir := filepath.Join(home, ".local", "lib", "spotter-sh", "shims")
	stateDir := filepath.Join(home, ".local", "state", "spotter-sh")
	if _, err := os.Stat(filepath.Join(stateDir, "key")); err != nil {
		t.Fatalf("missing installed key: %v", err)
	}

	// Add a stale shim whose target basename is spotter-sh and run --refresh.
	staleTarget := filepath.Join(t.TempDir(), "spotter-sh")
	if err := os.Symlink(staleTarget, filepath.Join(shimDir, "mariadb")); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = captureOutput(t, func() int { return cmdInstall([]string{"--user", "--refresh"}) })
	if code != 0 || !strings.Contains(stdout, "refresh: 2 shims linked, 1 stale shims removed") {
		t.Fatalf("cmdInstall --refresh -> code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Uninstall removes shimDir.
	code, stdout, _ = captureOutput(t, func() int { return cmdUninstall([]string{"--user"}) })
	if code != 0 || !strings.Contains(stdout, "removed ") {
		t.Fatalf("cmdUninstall -> code=%d stdout=%q", code, stdout)
	}
	if _, err := os.Stat(shimDir); !os.IsNotExist(err) {
		t.Fatalf("shimDir still exists after uninstall: err=%v", err)
	}

	// --system refuses non-root without touching system paths.
	if os.Geteuid() != 0 {
		code, _, stderr = captureOutput(t, func() int { return cmdInstall([]string{"--system"}) })
		if code != 1 || !strings.Contains(stderr, "needs root") {
			t.Fatalf("cmdInstall --system non-root -> code=%d stderr=%q", code, stderr)
		}
	}

	// Install failure when the home directory's .local entry is a regular file.
	badHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(badHome, ".local"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", badHome)
	code, _, stderr = captureOutput(t, func() int { return cmdInstall([]string{"--user"}) })
	if code != 1 || stderr == "" {
		t.Fatalf("cmdInstall with blocked home -> code=%d stderr=%q", code, stderr)
	}

	// publishUserKey errors on missing directory / key.
	if err := publishUserKey(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Errorf("publishUserKey on missing dir succeeded, want error")
	}
	emptyState := t.TempDir()
	if err := publishUserKey(emptyState); err == nil {
		t.Errorf("publishUserKey without key succeeded, want error")
	}
}

func TestCmdDoctor(t *testing.T) {
	realExe := isolateExeStamp(t)
	chdirTemp(t)
	home := t.TempDir()
	fakeBin := makeFakeBin(t, "rm", "git")
	shimDir := filepath.Join(home, ".local", "lib", "spotter-sh", "shims")
	stateDir := filepath.Join(home, ".local", "state", "spotter-sh")
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+fakeBin)
	if _, _, err := linkShims(shimDir, realExe, false); err != nil {
		t.Fatal(err)
	}
	if err := codes.EnsureKey(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := codes.WriteStamp(realExe, stateDir); err != nil {
		t.Fatal(err)
	}

	// Healthy user setup with auto-discovered shimDir, SPOTTER_SH_HOME ignored, and unset hook.
	t.Setenv("SPOTTER_SH_SHIM_DIR", "")
	t.Setenv("SPOTTER_SH_HOME", "/tmp/ignored-home")
	t.Setenv("SPOTTER_SH_HOOK", "")
	code, stdout, _ := captureOutput(t, cmdDoctor)
	if code != 0 {
		t.Fatalf("healthy cmdDoctor = %d, stdout:\n%s", code, stdout)
	}
	for _, want := range []string{
		"SPOTTER_SH_HOME is set and ignored",
		"every installed catalog command has a shim",
		"not set (code fallback)",
		"spawn snippet:",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("healthy cmdDoctor missing %q in:\n%s", want, stdout)
		}
	}

	// Unhealthy setup: missing key, missing shims, missing hook socket.
	if err := os.Remove(filepath.Join(stateDir, "key")); err != nil {
		t.Fatal(err)
	}
	emptyShims := t.TempDir()
	t.Setenv("SPOTTER_SH_SHIM_DIR", emptyShims)
	t.Setenv("PATH", fakeBin)
	t.Setenv("SPOTTER_SH_HOOK", filepath.Join(home, "no-such-hook.sock"))
	code, stdout, _ = captureOutput(t, cmdDoctor)
	if code != 1 || !strings.Contains(stdout, "FAIL  key") || !strings.Contains(stdout, "FAIL  hook") || !strings.Contains(stdout, "FAIL  shim-set") {
		t.Fatalf("unhealthy cmdDoctor -> code=%d stdout:\n%s", code, stdout)
	}
}

func TestCmdReport(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	chdirTemp(t)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "silent.jsonl")

	now := time.Now().UTC()
	recs := []silentlog.Record{
		{Schema: 1, TsUTC: now.Add(-48 * time.Hour).Format(time.RFC3339Nano), Raw: "rm -rf /bin", Verdict: "catch", Rule: "dir"},
		{Schema: 1, TsUTC: now.Add(-5 * time.Minute).Format(time.RFC3339Nano), Raw: "echo ok", Verdict: "pass"},
		{Schema: 1, TsUTC: now.Add(-4 * time.Minute).Format(time.RFC3339Nano), Raw: "rm -rf /usr", Verdict: "catch", Rule: "dir"},
		{Schema: 1, TsUTC: now.Add(-3 * time.Minute).Format(time.RFC3339Nano), Raw: "rm -rf /", Verdict: "hardblock", Rule: "root"},
	}
	var buf bytes.Buffer
	for _, r := range recs {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(logPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	code, stdout, _ := captureOutput(t, func() int { return cmdReport([]string{"--log", logPath}) })
	if code != 0 || !strings.Contains(stdout, "records 4\n") || !strings.Contains(stdout, "held 3\n") {
		t.Fatalf("cmdReport full -> code=%d stdout=%q", code, stdout)
	}

	code, stdout, _ = captureOutput(t, func() int { return cmdReport([]string{"--log", logPath, "--since", "1h"}) })
	if code != 0 || !strings.Contains(stdout, "records 3\n") {
		t.Fatalf("cmdReport --since 1h -> code=%d stdout=%q", code, stdout)
	}

	exportPath := filepath.Join(dir, "held.jsonl")
	code, stdout, _ = captureOutput(t, func() int { return cmdReport([]string{"--log", logPath, "--export", exportPath}) })
	if code != 0 || !strings.Contains(stdout, "export "+exportPath) {
		t.Fatalf("cmdReport --export -> code=%d stdout=%q", code, stdout)
	}
	expData, err := os.ReadFile(exportPath)
	if err != nil || len(strings.Split(strings.TrimSpace(string(expData)), "\n")) != 3 {
		t.Fatalf("exported held file err=%v data=%q", err, string(expData))
	}

	// Flag and error cases.
	for _, badArgs := range [][]string{
		{"--log"},
		{"--export"},
		{"--since"},
		{"--since", "not-a-duration"},
		{"--unknown"},
	} {
		code, _, _ := captureOutput(t, func() int { return cmdReport(badArgs) })
		if code != 2 {
			t.Errorf("cmdReport(%v) = %d, want 2", badArgs, code)
		}
	}

	// Export failure when target path is a directory.
	code, _, stderr := captureOutput(t, func() int { return cmdReport([]string{"--log", logPath, "--export", dir}) })
	if code != 1 || stderr == "" {
		t.Fatalf("cmdReport export to dir -> code=%d stderr=%q", code, stderr)
	}

	// Default silent-log fallback when config.Load fails (malformed .spotter-sh.toml leaves path empty).
	t.Run("fallback path requires non-empty HOME when config fails", func(t *testing.T) {
		brokenCwd := chdirTemp(t)
		if err := os.WriteFile(filepath.Join(brokenCwd, ".spotter-sh.toml"), []byte("[broken\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// With HOME set, cmdReport(nil) falls back to $HOME/.local/state/spotter-sh/silent.jsonl.
		fbHome := t.TempDir()
		t.Setenv("HOME", fbHome)
		homeLog := filepath.Join(fbHome, ".local", "state", "spotter-sh", "silent.jsonl")
		if err := os.MkdirAll(filepath.Dir(homeLog), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(homeLog, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ := captureOutput(t, func() int { return cmdReport(nil) })
		if code != 0 || !strings.Contains(stdout, "records 4\n") {
			t.Fatalf("cmdReport(nil) with fallback HOME -> code=%d stdout=%q", code, stdout)
		}

		// With HOME empty, cmdReport(nil) must NOT fall back to a relative .local/state/... path in cwd.
		decoyLog := filepath.Join(brokenCwd, ".local", "state", "spotter-sh", "silent.jsonl")
		if err := os.MkdirAll(filepath.Dir(decoyLog), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(decoyLog, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", "")
		code, stdout, _ = captureOutput(t, func() int { return cmdReport(nil) })
		if code != 0 || !strings.Contains(stdout, "records 0\n") {
			t.Fatalf("cmdReport(nil) with empty HOME -> code=%d stdout=%q, want records 0", code, stdout)
		}
	})
}

func TestCmdLog(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	// Missing log exits 0 with empty stdout.
	code, stdout, _ := captureOutput(t, func() int { return cmdLog(nil) })
	if code != 0 || stdout != "" {
		t.Fatalf("cmdLog missing -> code=%d stdout=%q", code, stdout)
	}

	logPath := filepath.Join(home, ".local", "state", "spotter-sh", "spotter.log")
	lg := journal.Logger{Path: logPath, Level: "all"}
	if err := lg.Write(journal.Event{Event: "catch", Cmd: "rm"}, false); err != nil {
		t.Fatal(err)
	}
	if err := lg.Write(journal.Event{Event: "catch", Cmd: "rm"}, false); err != nil {
		t.Fatal(err)
	}

	code, stdout, _ = captureOutput(t, func() int { return cmdLog(nil) })
	if code != 0 || !strings.Contains(stdout, `"cmd":"rm"`) {
		t.Fatalf("cmdLog raw -> code=%d stdout=%q", code, stdout)
	}
	code, stdout, _ = captureOutput(t, func() int { return cmdLog([]string{"--summary"}) })
	if code != 0 || !strings.Contains(stdout, "catch 2") || !strings.Contains(stdout, "cmd:rm 2") {
		t.Fatalf("cmdLog --summary -> code=%d stdout=%q", code, stdout)
	}

	// Directory at log path returns 1 for both modes.
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(logPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := captureOutput(t, func() int { return cmdLog(nil) }); code != 1 {
		t.Errorf("cmdLog on dir = %d, want 1", code)
	}
	if code, _, _ := captureOutput(t, func() int { return cmdLog([]string{"--summary"}) }); code != 1 {
		t.Errorf("cmdLog --summary on dir = %d, want 1", code)
	}
}

func TestCmdScan(t *testing.T) {
	code, _, stderr := captureOutput(t, func() int { return cmdScan(nil) })
	if code != 2 || !strings.Contains(stderr, "usage: spotter-sh scan") {
		t.Fatalf("cmdScan(nil) -> code=%d stderr=%q", code, stderr)
	}

	safeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(safeDir, "ok.sh"), []byte("#!/bin/sh\necho hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Non-.sh/.bash files are ignored.
	if err := os.WriteFile(filepath.Join(safeDir, "notes.txt"), []byte("rm -rf /\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := captureOutput(t, func() int { return cmdScan([]string{safeDir}) })
	if code != 0 || stdout != "" {
		t.Fatalf("cmdScan(safe) -> code=%d stdout=%q", code, stdout)
	}

	badDir := t.TempDir()
	shPath := filepath.Join(badDir, "bad.sh")
	bashPath := filepath.Join(badDir, "worse.bash")
	if err := os.WriteFile(shPath, []byte("rm -rf /\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bashPath, []byte("rm -rf /bin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ = captureOutput(t, func() int { return cmdScan([]string{badDir}) })
	if code != 1 || !strings.Contains(stdout, shPath) || !strings.Contains(stdout, bashPath) {
		t.Fatalf("cmdScan(bad) -> code=%d stdout=%q", code, stdout)
	}
}

func TestCmdConfigAndInit(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	work := chdirTemp(t)

	code, stdout, _ := captureOutput(t, func() int { return cmdConfig(nil) })
	if code != 0 || !strings.Contains(stdout, "mode = ") {
		t.Fatalf("cmdConfig valid -> code=%d stdout=%q", code, stdout)
	}

	if err := os.WriteFile(filepath.Join(work, ".spotter-sh.toml"), []byte("[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := captureOutput(t, func() int { return cmdConfig(nil) })
	if code != 122 || !strings.Contains(stderr, "Shell Spotter failed") {
		t.Fatalf("cmdConfig invalid toml -> code=%d stderr=%q", code, stderr)
	}

	code, stdout, _ = captureOutput(t, cmdInit)
	if code != 0 || !strings.Contains(stdout, "export PATH=") || !strings.Contains(stdout, home) {
		t.Fatalf("cmdInit -> code=%d stdout=%q", code, stdout)
	}
}

func TestLookPathHelpersAndCatalog(t *testing.T) {
	if cats := catalog(); len(cats) == 0 {
		t.Fatal("catalog is empty")
	}
	shimDir := t.TempDir()
	realBin := t.TempDir()
	if err := os.WriteFile(filepath.Join(shimDir, "rm"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realBin, "rm"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realBin, "git"), []byte("not-exec"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realBin, "dd"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+realBin)
	got, err := lookPathSkip("rm", shimDir)
	if err != nil || got != filepath.Join(realBin, "rm") {
		t.Errorf("lookPathSkip(rm) = (%q, %v), want %q", got, err, filepath.Join(realBin, "rm"))
	}
	if _, err := lookPathSkip("git", shimDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("lookPathSkip(non-exec git) = %v, want ErrNotExist", err)
	}
	if _, err := lookPathSkip("dd", shimDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("lookPathSkip(dir dd) = %v, want ErrNotExist", err)
	}
	if got := firstOnPath("rm"); got != filepath.Join(shimDir, "rm") {
		t.Errorf("firstOnPath(rm) = %q, want %q", got, filepath.Join(shimDir, "rm"))
	}
	if got := firstOnPath("no-such-binary"); got != "" {
		t.Errorf("firstOnPath(missing) = %q, want empty", got)
	}
}

func TestCLIDispatch(t *testing.T) {
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binBytes, err := os.ReadFile(selfExe)
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	bin := filepath.Join(binDir, "spotter-sh")
	if err := os.WriteFile(bin, binBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	work := t.TempDir()
	fakeBin := makeFakeBin(t, "rm", "git")
	silentLog := filepath.Join(t.TempDir(), "cli-silent.jsonl")

	run := func(stdin, pathOverride string, args ...string) (int, string, string) {
		cmd := exec.Command(bin, args...)
		cmd.Dir = work
		pathVal := fakeBin
		if pathOverride != "" {
			pathVal = pathOverride
		}
		cmd.Env = []string{
			"SPOTTER_SH_TEST_DISPATCH=1",
			"HOME=" + home,
			"PATH=" + pathVal,
			"SPOTTER_SH_SILENT_LOG=" + silentLog,
		}
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		err := cmd.Run()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				t.Fatalf("exec %v failed: %v", args, err)
			}
		}
		return code, outBuf.String(), errBuf.String()
	}

	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
		wantErr  string
	}{
		{"version", []string{"version"}, 0, spottersh.Version, ""},
		{"--version", []string{"--version"}, 0, spottersh.Version, ""},
		{"-V", []string{"-V"}, 0, spottersh.Version, ""},
		{"help", []string{"help"}, 0, "", "usage: spotter-sh"},
		{"--help", []string{"--help"}, 0, "", "usage: spotter-sh"},
		{"no args", nil, 2, "", "usage: spotter-sh"},
		{"unknown subcommand", []string{"nope"}, 2, "", "usage: spotter-sh"},
		{"exec missing argv", []string{"exec"}, 2, "", ""},
		{"test hint", []string{"test"}, 0, "", "go test ./..."},
		{"precheck claude allow", []string{"precheck", "--adapter", "claude", "--", "echo", "ok"}, 0, `"allow"`, ""},
		{"precheck claude deny", []string{"precheck", "--adapter", "claude", "--", "rm", "-rf", "/"}, 2, `"deny"`, ""},
		{"report bad flag", []string{"report", "--bogus"}, 2, "", "usage:"},
		{"init", []string{"init"}, 0, "export PATH=", ""},
		{"config", []string{"config"}, 0, "mode = ", ""},
		{"explain A", []string{"explain", "A"}, 0, "Case A", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := run("", "", tc.args...)
			if code != tc.wantCode {
				t.Errorf("exit = %d, want %d (out=%q err=%q)", code, tc.wantCode, out, errOut)
			}
			if tc.wantOut != "" && !strings.Contains(out, tc.wantOut) {
				t.Errorf("stdout = %q, want substring %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Errorf("stderr = %q, want substring %q", errOut, tc.wantErr)
			}
		})
	}

	// note-tool + report over the written silent log.
	code, _, _ := run("sudo reboot\n", "", "note-tool", "--kind", "aws-ssm", "--target", "i-1", "--shell", "sh")
	if code != 0 {
		t.Fatalf("cli note-tool exit = %d, want 0", code)
	}
	code, out, _ := run("", "", "report", "--log", silentLog)
	if code != 0 || !strings.Contains(out, "records 1\n") {
		t.Fatalf("cli report -> code=%d out=%q", code, out)
	}

	// install --user -> doctor -> uninstall --user in isolated temp HOME & binDir.
	code, out, errOut := run("", "", "install", "--user")
	if code != 0 || !strings.Contains(out, "installed 2 shims") {
		t.Fatalf("cli install --user -> code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(bin + ".state"); err != nil {
		t.Fatalf("expected stamp beside copied binary: %v", err)
	}
	shimDir := filepath.Join(home, ".local", "lib", "spotter-sh", "shims")
	code, out, errOut = run("", shimDir+string(os.PathListSeparator)+fakeBin, "doctor")
	if code != 0 || !strings.Contains(out, "ok  key") {
		t.Fatalf("cli doctor -> code=%d out=%q err=%q", code, out, errOut)
	}

	// Sealed host ancestor in enforce mode must be reported verbatim as "ok  mode  enforce" (not overwritten with silent).
	if !rollout.Scan().Found || rollout.HostMode() == "enforce" {
		cmd := exec.Command(selfExe, "doctor")
		cmd.Dir = work
		cmd.Env = []string{
			"SPOTTER_SH_TEST_CHILD_BIN=" + bin,
			"SPOTTER_SH_TEST_DISPATCH=1",
			"SPOTTER_SH_HOST=1",
			"SPOTTER_SH_MODE=enforce",
			"HOME=" + home,
			"PATH=" + shimDir + string(os.PathListSeparator) + fakeBin,
			"SPOTTER_SH_SILENT_LOG=" + silentLog,
		}
		outBytes, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sealed-host doctor failed: %v\n%s", err, string(outBytes))
		}
		if !strings.Contains(string(outBytes), "ok  mode  enforce\n") {
			t.Fatalf("sealed-host doctor output missing 'ok  mode  enforce':\n%s", string(outBytes))
		}
	}

	code, _, _ = run("", "", "uninstall", "--user")
	if code != 0 {
		t.Fatalf("cli uninstall --user exit = %d, want 0", code)
	}
}
