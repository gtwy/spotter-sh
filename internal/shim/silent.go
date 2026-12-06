// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package shim

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gtwy/spotter-sh/internal/envx"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gtwy/spotter-sh/internal/config"
	"github.com/gtwy/spotter-sh/internal/engine"
	"github.com/gtwy/spotter-sh/internal/precheck"
	"github.com/gtwy/spotter-sh/internal/redact"
	"github.com/gtwy/spotter-sh/internal/rollout"
	"github.com/gtwy/spotter-sh/internal/silentlog"
)

// job is the snapshot the detached judge reads. It does not carry the
// environment. The judge process inherited that, and the log must not.
type job struct {
	Argv         []string  `json:"argv"`
	Cwd          string    `json:"cwd"`
	Home         string    `json:"home"`
	Raw          string    `json:"raw"`
	SessionID    string    `json:"session_id"`
	TurnID       string    `json:"turn_id"`
	Surface      string    `json:"surface"`
	Sender       string    `json:"sender"`
	Trust        string    `json:"trust"`
	LogPath      string    `json:"log_path"`
	MaxBytes     int64     `json:"max_bytes"`
	MaxAgeSec    int64     `json:"max_age_sec"`
	Deadline     time.Time `json:"deadline"`
	JudgeDelayMS int64     `json:"judge_delay_ms"`
	// Bypass is a host-provided reason for a bypassed automated or scheduled
	// turn, exported via SPOTTER_SH_BYPASS. It only relabels the log row.
	Bypass string `json:"bypass,omitempty"`
	// Build marks a command started by a build tool (make, ninja, cargo,
	// a compiler). Its pass rows are not written.
	Build bool `json:"build,omitempty"`
}

// judgeForkEnv marks the reparented judge. It is set only on that
// grandchild. The intermediate process strips it, so a value on the
// command cannot skip the fork.
const judgeForkEnv = "SPOTTER_SH_JUDGE_FORK"

// judgeArgv0 is argv[0] of the judge re-exec. The role comes from this
// fixed name, never from the file name of the binary. A binary whose file
// is not called spotter-sh (a versioned or renamed install, a copy, a test
// build) used to read its own "__silent" call as a wrapped command named
// after the file. In silent mode that shim run started another judge, which
// was read the same way, and the chain of processes never ended.
const judgeArgv0 = "spotter-sh"

// IsJudgeCall reports the judge re-exec that judgeCmd starts. A shim link
// named rm is not one: `rm __silent` is a file name.
func IsJudgeCall(argv []string) bool {
	return len(argv) == 2 && argv[1] == "__silent" && filepath.Base(argv[0]) == judgeArgv0
}

// judgeCmd is the judge re-exec of this binary, whatever its file is called.
func judgeCmd(exe string) *exec.Cmd {
	cmd := exec.Command(exe, "__silent")
	cmd.Args[0] = judgeArgv0
	return cmd
}

// runSilent starts the real command immediately. A detached copy of this
// binary judges and appends the log. That copy is not a child of the
// command. If it fails to start, the command still runs.
func runSilent(argv []string, cwd, home string) int {
	name := invokedName(argv[0])
	judgeArgv := append([]string(nil), argv...)
	if got := filepath.Base(argv[0]); (got != name || strings.Contains(argv[0], "/")) && name != "" {
		// The log names the command, not the shim path a build tool or
		// script called it by.
		judgeArgv[0] = name
	}
	real, err := resolveReal(name, argv[0])
	var exitW *os.File
	if strings.TrimSpace(home) != "" {
		exitW = startJudgeSafe(judgeArgv, cwd, home)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, notFoundLine(name, err))
		finishJudge(exitW, 127)
		return 127
	}
	return execSilent(real, argv, childEnv(name, stripOK(os.Environ())), exitW)
}

// startJudgeSafe starts the logger. Silent mode fails open: a panic while
// taking the snapshot or starting the judge leaves the command to run.
func startJudgeSafe(argv []string, cwd, home string) (w *os.File) {
	defer func() {
		if rec := recover(); rec != nil {
			w = nil
		}
	}()
	return startJudge(snapshot(argv, cwd, home))
}

func snapshot(argv []string, cwd, home string) job {
	cfg, _ := config.Load(config.DefaultLocations(cwd))
	path := rollout.Var("SPOTTER_SH_SILENT_LOG")
	if path == "" {
		path = cfg.Log.SilentPath
	}
	if path == "" {
		path = filepath.Join(home, ".local", "state", "spotter-sh", "silent.jsonl")
	}
	maxBytes := int64(cfg.Log.SilentMaxMB) << 20
	if maxBytes <= 0 {
		maxBytes = 32 << 20
	}
	age := cfg.Log.SilentMaxAge
	if age <= 0 {
		age = 14 * 24 * time.Hour
	}
	trust := firstSet(envx.Get("TRUST"), rollout.Var("SPOTTER_SH_TRUST"))
	if trust == "" {
		trust = "none"
	}
	deadline := time.Now().Add(cfg.FailTimeout)
	if cfg.FailTimeout <= 0 {
		deadline = time.Now().Add(2 * time.Second)
	}
	return job{
		Argv:         argv,
		Cwd:          cwd,
		Home:         home,
		Raw:          rawCommand(argv),
		SessionID:    firstSet(envx.Get("SESSION"), rollout.Var("SPOTTER_SH_SESSION")),
		TurnID:       firstSet(envx.Get("TURN"), rollout.Var("SPOTTER_SH_TURN")),
		Surface:      firstSet(envx.Get("SURFACE"), rollout.Var("SPOTTER_SH_SURFACE")),
		Sender:       firstSet(envx.Get("SENDER"), rollout.Var("SPOTTER_SH_SENDER")),
		Trust:        trust,
		LogPath:      path,
		MaxBytes:     maxBytes,
		MaxAgeSec:    int64(age / time.Second),
		Deadline:     deadline,
		JudgeDelayMS: rollout.JudgeDelay().Milliseconds(),
		Bypass:       firstSet(envx.Get("BYPASS"), rollout.Var("SPOTTER_SH_BYPASS")),
		Build:        buildAncestor(),
	}
}

func rawCommand(argv []string) string {
	if s := parentScript(); s != "" && !buildAncestor() {
		return s
	}
	if s := envx.Get("LINE"); s != "" {
		return s
	}
	return strings.Join(argv, " ")
}

func parentScript() string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(os.Getppid()) + "/cmdline")
	if err != nil {
		return ""
	}
	var parts []string
	start := 0
	for i := 0; i <= len(b); i++ {
		if i != len(b) && b[i] != 0 {
			continue
		}
		if i > start {
			parts = append(parts, string(b[start:i]))
		}
		start = i + 1
	}
	if len(parts) < 3 {
		return ""
	}
	base := filepath.Base(parts[0])
	if (base == "bash" || base == "sh" || base == "dash") && (parts[1] == "-c" || parts[1] == "-lc") {
		return parts[2]
	}
	return ""
}

// buildTools start many short commands from their own recipes. Those
// commands are not the agent's script.
var buildTools = map[string]bool{
	"make": true, "gmake": true, "ninja": true, "cmake": true, "meson": true,
	"cargo": true, "rustc": true, "cc": true, "gcc": true, "g++": true, "c++": true,
	"clang": true, "ld": true, "collect2": true, "libtool": true, "configure": true,
	"autoreconf": true, "dpkg-buildpackage": true, "debuild": true, "bazel": true,
}

// buildAncestor reports a build tool among the nearest ancestors.
func buildAncestor() bool {
	pid := os.Getppid()
	for depth := 0; depth < 4 && pid > 1; depth++ {
		comm, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
		if err != nil {
			return false
		}
		if buildTools[strings.TrimSpace(string(comm))] {
			return true
		}
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return false
		}
		// pid (comm) state ppid ...; comm may hold spaces, so split after ')'.
		rest := string(stat)
		if k := strings.LastIndexByte(rest, ')'); k >= 0 {
			rest = rest[k+1:]
		}
		f := strings.Fields(rest)
		if len(f) < 2 {
			return false
		}
		next, err := strconv.Atoi(f[1])
		if err != nil {
			return false
		}
		pid = next
	}
	return false
}

// startJudge forks the logger and returns the exit-code pipe.
// A nil pipe means the logger did not start. The command still runs.
// The logger's parent exits before this returns, so the judge is
// reparented and is not a child of the process that later execs.
func startJudge(j job) *os.File {
	exe, err := judgeExe()
	if err != nil {
		return nil
	}
	snapR, snapW, err := os.Pipe()
	if err != nil {
		return nil
	}
	exitR, exitW, err := os.Pipe()
	if err != nil {
		snapR.Close()
		snapW.Close()
		return nil
	}
	cmd := judgeCmd(exe)
	cmd.Stdin = snapR
	cmd.ExtraFiles = []*os.File{exitR}
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.Env = withoutEnv(os.Environ(), judgeForkEnv)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		snapR.Close()
		snapW.Close()
		exitR.Close()
		exitW.Close()
		return nil
	}
	snapR.Close()
	exitR.Close()
	if err := cmd.Wait(); err != nil {
		snapW.Close()
		exitW.Close()
		return nil
	}
	if err := json.NewEncoder(snapW).Encode(j); err != nil {
		snapW.Close()
		exitW.Close()
		return nil
	}
	snapW.Close()
	return exitW
}

// detachJudge is the intermediate __silent process. It forks the real
// judge into a new session and exits so that judge is reparented.
func detachJudge() int {
	exe, err := judgeExe()
	if err != nil {
		return 1
	}
	dup, err := syscall.Dup(3)
	if err != nil {
		return 1
	}
	exitR := os.NewFile(uintptr(dup), "exit")
	defer exitR.Close()
	cmd := judgeCmd(exe)
	cmd.Stdin = os.Stdin
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.ExtraFiles = []*os.File{exitR}
	cmd.Env = append(withoutEnv(os.Environ(), judgeForkEnv), judgeForkEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 1
	}
	return 0
}

func judgeExe() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return exe, nil
}

func withoutEnv(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func finishJudge(w *os.File, code int) {
	if w == nil {
		return
	}
	fmt.Fprintf(w, "%d\n", code)
	w.Close()
}

func runChild(real string, argv, env []string) int {
	if len(argv) > 0 {
		env = childEnv(argv[0], env)
	}
	runtime.LockOSThread()
	_ = engine.DropThread()
	proc, err := startInGroup(real, argv, env)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			fmt.Fprintf(os.Stderr, "Shell Spotter: %s: command not found\n", argv[0])
			return 127
		}
		return 127
	}
	stop := forwardSignals(proc)
	defer stop()
	st, err := proc.Wait()
	if err != nil {
		return 1
	}
	if st.Success() {
		return 0
	}
	ws, ok := st.Sys().(syscall.WaitStatus)
	if !ok {
		return 1
	}
	if ws.Exited() {
		return ws.ExitStatus()
	}
	if ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return 1
}

// SilentWorker is the detached judge. It never affects the command's exit.
func SilentWorker() int {
	if os.Getenv(judgeForkEnv) != "1" {
		return detachJudge()
	}
	_ = os.Unsetenv(judgeForkEnv)
	var j job
	if err := json.NewDecoder(os.Stdin).Decode(&j); err != nil {
		return 0
	}
	exitCh := make(chan int, 1)
	go func() {
		f := os.NewFile(3, "exit")
		if f == nil {
			exitCh <- -1
			return
		}
		defer f.Close()
		var n int
		if _, err := fmt.Fscan(f, &n); err != nil {
			exitCh <- -1
			return
		}
		exitCh <- n
	}()
	if j.JudgeDelayMS > 0 {
		d := time.Duration(j.JudgeDelayMS) * time.Millisecond
		if d > 5*time.Second {
			d = 5 * time.Second
		}
		time.Sleep(d)
	}
	start := time.Now()
	rec := judgeJob(j)
	rec.JudgeMS = time.Since(start).Milliseconds()
	code := <-exitCh
	if code < 0 {
		rec.Error = joinErr(rec.Error, "exit unknown")
	} else {
		rec.ExitCode = &code
	}
	if j.Build && rec.Verdict == "pass" {
		return 0
	}
	opt := silentlog.Options{Path: j.LogPath, MaxBytes: j.MaxBytes, MaxAge: time.Duration(j.MaxAgeSec) * time.Second}
	_ = silentlog.Write(rec, opt)
	return 0
}

func judgeJob(j job) silentlog.Record {
	cfg, err := config.Load(config.DefaultLocations(j.Cwd))
	rec := silentlog.Record{
		SessionID: j.SessionID,
		TurnID:    j.TurnID,
		Surface:   j.Surface,
		Sender:    j.Sender,
		Trust:     j.Trust,
		Cwd:       j.Cwd,
		Raw:       j.Raw,
		Argv:      append([]string{}, j.Argv...),
		Layer:     "engine",
		Verdict:   "pass",
	}
	if err != nil {
		rec.Error = "invalid config"
		rec.Verdict = "catch"
		rec.Rule = "spotter-error"
		rec.CatchID = wouldID()
		return rec
	}
	if j.Home == "" {
		j.Home = engine.HomeDir()
	}
	deadline := j.Deadline
	if deadline.IsZero() {
		deadline = time.Now().Add(cfg.FailTimeout)
	}
	in := engine.Input{
		Argv: j.Argv, Cwd: j.Cwd, Env: os.Environ(), Home: j.Home, Config: cfg,
		StdinKind: "null", Hostname: hostname(), Deadline: deadline,
	}
	out := engine.Decide(in)
	rec.Verdict = verdictOf(out.Action)
	rec.Rule = out.Case
	rec.Reason = firstText(out.Message, out.Consequence, out.Report)
	rec.Timeout = out.Affected.TimedOut
	rec.Targets = append([]string{}, out.Affected.Top...)
	if out.Action == "fail" {
		rec.Error = joinErr(rec.Error, "spotter error")
		rec.Rule = "spotter-error"
	}
	pre := precheck.ScanAt(j.Raw, j.Cwd, j.Home)
	if pre.Action == "hardblock" || pre.Action == "catch" {
		rec.Layer = "precheck"
		if pre.Action == "hardblock" || rec.Verdict == "pass" {
			rec.Verdict = verdictOf(pre.Action)
			if pre.Case != "" {
				rec.Rule = pre.Case
			}
			if pre.Message != "" {
				rec.Reason = pre.Message
			}
		}
	}
	files, dirs, link, protected, targets := describeTargets(j.Cwd, j.Argv, out)
	rec.Files = files
	rec.Dirs = dirs
	rec.Symlink = link
	rec.Protected = protected
	if len(targets) > 0 {
		rec.Targets = targets
	}
	if rec.Verdict == "catch" && strings.TrimSpace(j.Bypass) != "" && rec.Rule != "spotter-error" {
		rec.Verdict = "bypassed"
		rec.Reason = "bypass: " + j.Bypass + " | " + rec.Reason
	}
	if rec.Verdict != "pass" && rec.CatchID == "" {
		rec.CatchID = wouldID()
	}
	red := redact.New(cfg.RedactExtra)
	vals := red.SecretValues(j.Argv)
	rec.Raw = red.MaskValues(red.Apply(rec.Raw), vals)
	rec.Reason = red.MaskValues(red.Apply(rec.Reason), vals)
	rec.Argv = red.Argv(rec.Argv)
	rec.Targets = red.Argv(rec.Targets)
	rec.Protected = red.Argv(rec.Protected)
	return rec
}

func verdictOf(action string) string {
	switch action {
	case "catch", "fail":
		return "catch"
	case "hardblock":
		return "hardblock"
	default:
		return "pass"
	}
}

func firstText(parts ...string) string {
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			return p
		}
	}
	return ""
}

func firstSet(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func joinErr(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "; " + b
}

func wouldID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	const hexd = "0123456789abcdef"
	out := make([]byte, 16)
	for i, c := range b {
		out[i*2] = hexd[c>>4]
		out[i*2+1] = hexd[c&0xf]
	}
	return "would-" + string(out)
}

func describeTargets(cwd string, argv []string, out engine.Outcome) (files, dirs int, link bool, protected, targets []string) {
	targets = append([]string{}, out.Affected.Top...)
	if len(targets) == 0 {
		targets = pathArgs(cwd, argv)
	}
	protected = []string{}
	for _, p := range targets {
		if p == "" {
			continue
		}
		if markerAbove(p) || out.Affected.Protected {
			protected = append(protected, p)
		}
		st, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if st.Mode()&os.ModeSymlink != 0 {
			link = true
		}
		if skipWalk(p) {
			if st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
				dirs++
			} else {
				files++
			}
			continue
		}
		if st.IsDir() {
			f, d := countTree(p, 64, time.Now().Add(200*time.Millisecond))
			files += f
			dirs += d
			continue
		}
		files++
	}
	if files+dirs == 0 && out.Affected.Count > 0 {
		files = out.Affected.Count
	}
	return files, dirs, link, protected, targets
}

func pathArgs(cwd string, argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	var out []string
	skip := false
	for i, a := range argv {
		if i == 0 || skip {
			skip = false
			continue
		}
		if a == "--" {
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			continue
		}
		if !filepath.IsAbs(a) {
			a = filepath.Join(cwd, a)
		}
		out = append(out, filepath.Clean(a))
	}
	return out
}

func skipWalk(p string) bool {
	c := filepath.Clean(p)
	switch c {
	case "/", "/bin", "/etc", "/usr", "/home", "/var", "/lib", "/lib64", "/sbin", "/opt", "/root", "/boot":
		return true
	default:
		return false
	}
}

func markerAbove(path string) bool {
	dir := path
	for i := 0; i < 32; i++ {
		if _, err := os.Stat(filepath.Join(dir, ".spotter-sh-protect")); err == nil {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
	return false
}

func countTree(root string, left int, deadline time.Time) (files, dirs int) {
	if left <= 0 || time.Now().After(deadline) {
		return 0, 1
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, 1
	}
	dirs = 1
	for _, e := range entries {
		if time.Now().After(deadline) || left <= 0 {
			break
		}
		left--
		p := filepath.Join(root, e.Name())
		if e.IsDir() {
			f, d := countTree(p, left, deadline)
			files += f
			dirs += d
			continue
		}
		files++
	}
	return files, dirs
}
