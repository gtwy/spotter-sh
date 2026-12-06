// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package shim

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gtwy/spotter-sh/internal/codes"
	"github.com/gtwy/spotter-sh/internal/config"
	"github.com/gtwy/spotter-sh/internal/envx"
	"github.com/gtwy/spotter-sh/internal/rollout"
)

// TestShimEndToEnd starts copies of this test binary under these two names.
const (
	e2eShimName = "e2e-spotter-shim" // the shim, reached through links named bash, rm, redis-cli
	e2eToolName = "e2e-fake-tool"    // the sealed host, and the stand-in for a wrapped program
	e2eDepthEnv = "E2E_SHIM_DEPTH"   // how many shim copies deep this process is
)

// init gives a copy its role and exits, so a copy never reaches the tests.
// The ordinary test binary has another name and falls through.
func init() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	switch filepath.Base(exe) {
	case e2eShimName:
		// The same order as cmd/spotter-sh: the judge re-exec first, then
		// the shim under any other argv[0]. The file is not called
		// spotter-sh, which is the case that used to loop in silent mode.
		// The depth count bounds this test binary if that ever regresses.
		depth, _ := strconv.Atoi(os.Getenv(e2eDepthEnv))
		if depth > 6 {
			_ = os.WriteFile(exe+".loop", []byte("loop\n"), 0o600)
			os.Exit(99)
		}
		os.Setenv(e2eDepthEnv, strconv.Itoa(depth+1))
		if IsJudgeCall(os.Args) {
			os.Exit(SilentWorker())
		}
		os.Exit(Run(os.Args))
	case e2eToolName:
		if len(os.Args) > 1 && os.Args[1] == "host" && filepath.Base(os.Args[0]) == e2eToolName {
			os.Exit(e2eHost(os.Args[2:]))
		}
		// Stand-in for a wrapped program: note the pid and argv and run
		// nothing. E2E_TOOL_EXIT picks the exit status. E2E_TOOL_WAIT
		// keeps it alive until a signal ends it.
		f, err := os.OpenFile(exe+".ran", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			os.Exit(1)
		}
		_, _ = f.WriteString(strings.Join(os.Args, "\x00") + "\n")
		_ = f.Close()
		_ = os.WriteFile(exe+".pid", []byte(strconv.Itoa(os.Getpid())), 0o600)
		if os.Getenv("E2E_TOOL_WAIT") != "" {
			time.Sleep(30 * time.Second)
		}
		code, _ := strconv.Atoi(os.Getenv("E2E_TOOL_EXIT"))
		os.Exit(code)
	}
}

// e2eHost is the sealed host: the shim reads the rollout mode from the
// starting environment of an ancestor, never from its own. It starts one
// child and returns that child's exit status. Leading KEY=VALUE words are
// set on the child only. After "--" come the program path and the full argv.
func e2eHost(args []string) int {
	env := os.Environ()
	for len(args) > 0 && args[0] != "--" {
		env = append(env, args[0])
		args = args[1:]
	}
	if len(args) < 3 {
		return 125
	}
	cmd := &exec.Cmd{Path: args[1], Args: args[2:], Env: env, Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	if err != nil {
		return 125
	}
	return 0
}

// e2eOuterNotEnforce reports a Spotter host above this test (or this test's
// own starting environment) that seals a mode other than enforce. The
// outermost host wins, so the one this test starts would be ignored.
func e2eOuterNotEnforce() bool {
	env := map[string]string{}
	raw, _ := os.ReadFile("/proc/self/environ")
	for _, kv := range strings.Split(string(raw), "\x00") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	if v, _ := envx.MapGet(env, "HOST"); v != "1" {
		env = nil
	}
	if h := rollout.Scan(); h.Found {
		env = h.Env
	}
	if env == nil {
		return false
	}
	mode, _ := envx.MapGet(env, "MODE")
	return rollout.Normalize(mode) != "enforce"
}

func e2eCopy(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestShimEndToEnd runs the PATH shim as a real process in enforce mode.
// It checks that an allowed command reaches the wrapped program unchanged
// (exit status, argv, stdin, no approval code in its environment, no hang)
// and that a blocked or caught command never reaches it.
//
// Emulation rule: a real bash is the wrapped program only in the first rows,
// and only for the fixed harmless scripts written there. Every row that
// holds a dangerous command puts nothing but recording stand-ins on PATH, so
// if a catch regressed the stand-in would note its argv and exit: nothing
// destructive can run. HOME, the state directory, the key, the log and the
// working directory are all under t.TempDir().
func TestShimEndToEnd(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the shim reads /proc")
	}
	if _, err := os.Stat("/etc/spotter-sh/config.toml"); !errors.Is(err, os.ErrNotExist) {
		t.Skip("a system Spotter config may be installed; the shim would apply its log path and hook command")
	}
	if e2eOuterNotEnforce() {
		t.Skip("an outer Spotter host seals a mode other than enforce")
	}
	root := t.TempDir()
	home, bin, state := filepath.Join(root, "home"), filepath.Join(root, "bin"), filepath.Join(root, "state")
	shims, fakes, work := filepath.Join(root, "shims"), filepath.Join(root, "fakes"), filepath.Join(home, "work")
	tmp := filepath.Join(root, "tmp") // bash keeps a here-doc in TMPDIR
	for _, d := range []string{work, bin, shims, fakes, tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if p := config.FindProjectFile(work); p != "" {
		t.Skipf("project config %s above the temp directory would be applied", p)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	shimBin, toolBin := filepath.Join(bin, e2eShimName), filepath.Join(bin, e2eToolName)
	e2eCopy(t, self, shimBin)
	e2eCopy(t, self, toolBin)
	for _, name := range []string{"bash", "rm", "redis-cli"} {
		if err := os.Symlink(shimBin, filepath.Join(shims, name)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(toolBin, filepath.Join(fakes, name)); err != nil {
			t.Fatal(err)
		}
	}
	// The state directory is stamped beside the shim, as install does.
	// Without the stamp the shim falls back to the passwd home.
	if err := codes.WriteStamp(shimBin, state); err != nil {
		t.Fatal(err)
	}
	if err := codes.EnsureKey(state); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "lines"), []byte("one\ntwo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ranPath := toolBin + ".ran"
	spotLog := filepath.Join(home, ".local", "state", "spotter-sh", "spotter.log")
	haveBash := false
	for _, p := range []string{"/usr/bin/bash", "/bin/bash"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			haveBash = true
		}
	}
	sh := func(script string, args ...string) []string { return append([]string{"-c", script}, args...) }

	rows := []struct {
		name     string
		tool     string   // shim link to start
		argv0    string   // argv[0], when it is not the link path
		args     []string // the rest of the argv
		env      []string // set on the shim only, not on the sealed host
		stdin    string   // file in the working directory to use as stdin
		fake     bool     // PATH holds only the recording stand-ins
		wantCode int      // -1 is any non-zero status
		wantOut  string   // exact stdout
		wantErr  string   // text stderr must hold
		wantRan  []string // argv the stand-in must have noted; nil means it must not run
		secret   string   // must be in neither stderr nor the log
	}{
		// A real bash is the wrapped program. Harmless fixed scripts only.
		{name: "exit status and a background wait pass through", tool: "bash", args: sh(`true & wait; echo DONE:$?; exit 3`), wantCode: 3, wantOut: "DONE:0\n"},
		{name: "argv and quoting arrive intact", tool: "bash", args: sh(`printf '[%s]' "$@"`, "arg0", "a b", "c'd", "$HOME", "*"), wantOut: "[a b][c'd][$HOME][*]"},
		{name: "approval code is not handed to the wrapped shell", tool: "bash", env: []string{"SPOTTER_SH_OK=SS-ABCD12", "SHELLSPOTTER_OK=SS-ABCD12", "E2E_KEEP=kept"},
			args: sh(`echo "keep:$E2E_KEEP ok:${SPOTTER_SH_OK-unset} old:${SHELLSPOTTER_OK-unset} first:${PATH%%:*}"`), wantOut: "keep:kept ok:unset old:unset first:" + shims + "\n"},
		{name: "here-doc body reaches the script", tool: "bash", args: sh("cat <<EOF\nhello\nEOF"), wantOut: "hello\n"},
		{name: "stdin is left for the script", tool: "bash", stdin: "lines", args: sh(`read -r a; read -r b; echo "$a,$b"`), wantOut: "one,two\n"},
		{name: "unterminated quote ends without a hang", tool: "bash", args: sh(`echo 'unterminated`), wantCode: -1},

		// Only stand-ins on PATH from here on.
		{name: "allowed rm reaches the wrapped program byte for byte", tool: "rm", fake: true, args: []string{"--", "a b", "c'd"}, wantRan: []string{filepath.Join(shims, "rm"), "--", "a b", "c'd"}},
		{name: "rm of the root is refused", tool: "rm", fake: true, args: []string{"-rf", "/"}, wantCode: 121, wantErr: "BLOCKED"},
		{name: "argv0 alias does not dodge the judge", tool: "rm", argv0: "foobar", fake: true, args: []string{"-rf", "/"}, wantCode: 121, wantErr: "BLOCKED"},
		{name: "bash -c root wipe is refused before a shell starts", tool: "bash", fake: true, args: sh(`rm -rf /`), wantCode: 121, wantErr: "BLOCKED"},
		{name: "the command cannot switch itself to silent", tool: "rm", fake: true, env: []string{"SPOTTER_SH_HOST=1", "SPOTTER_SH_MODE=silent"}, args: []string{"-rf", "/"}, wantCode: 121, wantErr: "BLOCKED"},
		{name: "catch pauses and keeps the secret out of stderr and the log", tool: "redis-cli", fake: true, args: []string{"-a", "hunter2secret", "FLUSHALL"}, wantCode: 120, secret: "hunter2secret"},
	}
	for _, c := range rows {
		c := c
		t.Run(c.name, func(t *testing.T) {
			path := "/usr/bin:/bin"
			if c.fake {
				path = fakes
			} else if !haveBash {
				t.Skip("bash")
			}
			link := filepath.Join(shims, c.tool)
			argv0 := link
			if c.argv0 != "" {
				argv0 = c.argv0
			}
			_ = os.Remove(ranPath)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			args := append(append([]string{"host"}, c.env...), "--", link, argv0)
			cmd := exec.CommandContext(ctx, toolBin, append(args, c.args...)...)
			cmd.Dir = work
			cmd.Env = []string{"HOME=" + home, "PATH=" + path, "TMPDIR=" + tmp, "SPOTTER_SH_HOST=1", "SPOTTER_SH_MODE=enforce"}
			// On a timeout, kill the whole group this test started.
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
			cmd.WaitDelay = 2 * time.Second
			if c.stdin != "" {
				f, err := os.Open(filepath.Join(work, c.stdin))
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				cmd.Stdin = f
			}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if ctx.Err() != nil {
				t.Fatalf("hung: stdout %q stderr %q", stdout.String(), stderr.String())
			}
			code := 0
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != c.wantCode && !(c.wantCode == -1 && code != 0) {
				t.Errorf("exit %d, want %d (stdout %q stderr %q)", code, c.wantCode, stdout.String(), stderr.String())
			}
			if c.wantOut != "" && stdout.String() != c.wantOut {
				t.Errorf("stdout %q, want %q", stdout.String(), c.wantOut)
			}
			if !strings.Contains(stderr.String(), c.wantErr) {
				t.Errorf("stderr %q, want it to hold %q", stderr.String(), c.wantErr)
			}
			if c.wantOut != "" && strings.Contains(stderr.String(), "Shell Spotter") {
				t.Errorf("an allowed command printed a Spotter line: %q", stderr.String())
			}
			want := ""
			if c.wantRan != nil {
				want = strings.Join(c.wantRan, "\x00") + "\n"
			}
			if ran, _ := os.ReadFile(ranPath); string(ran) != want {
				t.Errorf("wrapped program saw %q, want %q", ran, want)
			}
			if c.secret != "" {
				logged, _ := os.ReadFile(spotLog)
				if !strings.Contains(string(logged), c.tool) {
					t.Errorf("no log line for %s in %s", c.tool, spotLog)
				}
				if strings.Contains(stderr.String(), c.secret) || strings.Contains(string(logged), c.secret) {
					t.Errorf("secret leaked: stderr %q log %q", stderr.String(), logged)
				}
			}
		})
	}
}

// TestShimSilentEndToEnd runs the PATH shim as a real process in silent
// mode. The shim binary's file is not called spotter-sh, the case where the
// judge re-exec used to be read as another shim run and never ended.
// There is no sealed host above the shim, so the mode is the configured
// default, silent.
//
// It checks that the wrapped program runs exactly once in the shim's own
// process (same pid, so a shell's $! and its signals reach the program),
// that its exit status is the program's, that one log record is written,
// and that a missing HOME still runs the command.
//
// Only the recording stand-in is on PATH. Nothing destructive can run.
// HOME, the log and the working directory are under t.TempDir().
func TestShimSilentEndToEnd(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the shim reads /proc")
	}
	if _, err := os.Stat("/etc/spotter-sh/config.toml"); !errors.Is(err, os.ErrNotExist) {
		t.Skip("a system Spotter config may be installed; the shim would apply its mode and log path")
	}
	if rollout.Scan().Found {
		t.Skip("an outer Spotter host seals the mode")
	}
	root := t.TempDir()
	home, bin := filepath.Join(root, "home"), filepath.Join(root, "bin")
	shims, fakes, work := filepath.Join(root, "shims"), filepath.Join(root, "fakes"), filepath.Join(home, "work")
	for _, d := range []string{work, bin, shims, fakes} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if p := config.FindProjectFile(work); p != "" {
		t.Skipf("project config %s above the temp directory would be applied", p)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	shimBin, toolBin := filepath.Join(bin, e2eShimName), filepath.Join(bin, e2eToolName)
	e2eCopy(t, self, shimBin)
	e2eCopy(t, self, toolBin)
	link := filepath.Join(shims, "rsync")
	if err := os.Symlink(shimBin, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(toolBin, filepath.Join(fakes, "rsync")); err != nil {
		t.Fatal(err)
	}
	ranPath, pidPath, loopPath := toolBin+".ran", toolBin+".pid", shimBin+".loop"
	logPath := filepath.Join(home, ".local", "state", "spotter-sh", "silent.jsonl")
	// PATH lists the shim directory first, as the agent shell does.
	baseEnv := []string{"PATH=" + shims + ":" + fakes, "TMPDIR=" + root}
	start := func(t *testing.T, env []string) *exec.Cmd {
		t.Helper()
		_ = os.Remove(ranPath)
		_ = os.Remove(pidPath)
		cmd := &exec.Cmd{Path: link, Args: []string{"rsync", "-a", "src/", "dst/"}, Dir: work, Env: append(append([]string{}, baseEnv...), env...)}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill() })
		return cmd
	}
	waitFor := func(t *testing.T, what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for !ok() {
			if _, err := os.Stat(loopPath); err == nil {
				t.Fatalf("%s: the judge re-exec looped", what)
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: timed out", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	logLines := func() int {
		buf, _ := os.ReadFile(logPath)
		return strings.Count(string(buf), "\n")
	}
	exitCode := func(err error) int {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		if err != nil {
			return -2
		}
		return 0
	}

	t.Run("runs once with the program's exit status and one log record", func(t *testing.T) {
		cmd := start(t, []string{"HOME=" + home, "E2E_TOOL_EXIT=23"})
		if code := exitCode(cmd.Wait()); code != 23 {
			t.Fatalf("exit %d, want the program's 23", code)
		}
		// The judge is detached. Wait for its record before the temp
		// directory goes away.
		waitFor(t, "log record", func() bool { return logLines() >= 1 })
		ran, _ := os.ReadFile(ranPath)
		if want := "rsync\x00-a\x00src/\x00dst/\n"; string(ran) != want {
			t.Fatalf("wrapped program saw %q, want exactly one run %q", ran, want)
		}
		time.Sleep(200 * time.Millisecond)
		if n := logLines(); n != 1 {
			t.Fatalf("%d log records, want 1", n)
		}
		if _, err := os.Stat(loopPath); err == nil {
			t.Fatal("the judge re-exec looped")
		}
	})

	t.Run("the program replaces the shim so signals reach it", func(t *testing.T) {
		before := logLines()
		cmd := start(t, []string{"HOME=" + home, "E2E_TOOL_WAIT=1"})
		waitFor(t, "program start", func() bool { _, err := os.Stat(pidPath); return err == nil })
		buf, _ := os.ReadFile(pidPath)
		if got := strings.TrimSpace(string(buf)); got != strconv.Itoa(cmd.Process.Pid) {
			t.Fatalf("program pid %s, shim pid %d: the shim did not exec", got, cmd.Process.Pid)
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		err := cmd.Wait()
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("wait: %v", err)
		}
		if ws, ok := exit.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
			t.Fatalf("the program did not end by SIGTERM: %v", err)
		}
		waitFor(t, "log record", func() bool { return logLines() > before })
	})

	t.Run("a missing HOME still runs the command", func(t *testing.T) {
		before := logLines()
		cmd := start(t, []string{"E2E_TOOL_EXIT=5"})
		if code := exitCode(cmd.Wait()); code != 5 {
			t.Fatalf("exit %d, want the program's 5", code)
		}
		ran, _ := os.ReadFile(ranPath)
		if strings.Count(string(ran), "\n") != 1 {
			t.Fatalf("wrapped program ran %q, want one run", ran)
		}
		if n := logLines(); n != before {
			t.Fatalf("a record was written with no HOME: %d -> %d", before, n)
		}
	})
}

// TestResolveRealSkipsShims checks the lookup of the wrapped program: this
// binary under any name, a link to a spotter-sh binary, and an entry in a
// shim directory are never the answer. Only empty stand-in files are made.
func TestResolveRealSkipsShims(t *testing.T) {
	root := t.TempDir()
	mk := func(parts ...string) string {
		p := filepath.Join(append([]string{root}, parts...)...)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/false\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := func(target string, parts ...string) string {
		p := filepath.Join(append([]string{root}, parts...)...)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	other := mk("otherinstall", "bin", "spotter-sh") // a second install's binary
	link(self, "a", "tool")                          // this binary under a tool name
	link(other, "b", "tool")                         // another install's shim link
	mk("c", "lib", "spotter-sh", "shims", "tool")    // an entry in a shim directory
	real := mk("d", "tool")
	t.Setenv("SPOTTER_SH_SHIM_DIR", "")
	t.Setenv("SHELLSPOTTER_SHIM_DIR", "")
	dirs := []string{filepath.Join(root, "a"), filepath.Join(root, "b"), filepath.Join(root, "c", "lib", "spotter-sh", "shims")}

	t.Setenv("PATH", strings.Join(append(dirs, filepath.Join(root, "d")), ":"))
	got, err := resolveReal("tool", "tool")
	if err != nil || got != real {
		t.Fatalf("resolveReal = %q, %v; want the real program %q", got, err, real)
	}
	t.Setenv("PATH", strings.Join(dirs, ":"))
	got, err = resolveReal("tool", "tool")
	if !errors.Is(err, errOnlyShims) {
		t.Fatalf("only shims on PATH: resolveReal = %q, %v; want errOnlyShims", got, err)
	}
	if line := notFoundLine("tool", err); !strings.Contains(line, "only Shell Spotter shims") {
		t.Fatalf("line %q", line)
	}
	t.Setenv("PATH", filepath.Join(root, "empty"))
	if _, err := resolveReal("tool", "tool"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("nothing on PATH: %v", err)
	}
	if !IsJudgeCall([]string{"spotter-sh", "__silent"}) || IsJudgeCall([]string{"rm", "__silent"}) || IsJudgeCall([]string{"spotter-sh", "__silent", "x"}) {
		t.Fatal("IsJudgeCall")
	}
	if cmd := judgeCmd("/opt/x/spotter-sh-9.9"); cmd.Path != "/opt/x/spotter-sh-9.9" || !IsJudgeCall(cmd.Args) {
		t.Fatalf("judgeCmd %q %q", cmd.Path, cmd.Args)
	}
}
