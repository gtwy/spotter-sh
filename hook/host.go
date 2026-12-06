// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package hook

import (
	"crypto/rand"
	"encoding/hex"
	"github.com/gtwy/spotter-sh/internal/envx"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gtwy/spotter-sh/internal/config"
	"github.com/gtwy/spotter-sh/internal/precheck"
	"github.com/gtwy/spotter-sh/internal/rollout"
	"github.com/gtwy/spotter-sh/internal/silentlog"
)

// Note is the identity and text for one silent-mode script log.
type Note struct {
	SessionID string
	TurnID    string
	Surface   string
	Sender    string
	Trust     string
	Cwd       string
	Script    string
	// Bypass is a host-provided reason for a bypassed scheduled or automated
	// command. A would-be catch with Bypass set is logged with verdict
	// "bypassed" and the rule it would have hit. A hard block is never bypassed.
	Bypass string
	// Layer overrides the log layer (default precheck).
	Layer string
}

// SealHost seals the rollout mode on this process from the config at cwd.
// The result is silent or enforce. A later call returns the same seal.
func SealHost(cwd string) string {
	mode := ""
	if cfg, err := config.Load(config.DefaultLocations(cwd)); err == nil {
		mode = cfg.Mode
	}
	return rollout.Capture(mode)
}

// ConfiguredMode is the sealed mode, or the mode SealHost would seal.
// It does not modify the process environment.
func ConfiguredMode(cwd string) string {
	if envx.Get("HOST") == "1" {
		if m := rollout.Normalize(envx.Get("MODE")); m != "" {
			return m
		}
	}
	if m := rollout.Normalize(envx.Get("MODE")); m != "" {
		return m
	}
	mode := ""
	if cfg, err := config.Load(config.DefaultLocations(cwd)); err == nil {
		mode = rollout.Normalize(cfg.Mode)
	}
	if mode == "" {
		return "silent"
	}
	return mode
}

// NoteScript logs the Layer-1 verdict that would have applied. It returns
// immediately. The exit code is read from exitc when the command finishes.
// A missing code after 30 minutes is recorded as unknown. A log failure
// does not affect the command.
func NoteScript(n Note, exitc <-chan int) {
	go noteScript(n, exitc)
}

func noteScript(n Note, exitc <-chan int) {
	rec := silentlog.Record{
		SessionID: n.SessionID,
		TurnID:    n.TurnID,
		Surface:   n.Surface,
		Sender:    n.Sender,
		Trust:     n.Trust,
		Cwd:       n.Cwd,
		Raw:       n.Script,
		Layer:     "precheck",
		Verdict:   "pass",
	}
	if n.Layer != "" {
		rec.Layer = n.Layer
	}
	r := precheck.ScanAt(n.Script, n.Cwd, os.Getenv("HOME"))
	applyVerdict(&rec, r, n.Bypass)
	if exitc == nil {
		_ = silentlog.Write(rec, silentOptions(n.Cwd))
		return
	}
	timer := time.NewTimer(30 * time.Minute)
	defer timer.Stop()
	select {
	case code := <-exitc:
		rec.ExitCode = &code
	case <-timer.C:
		rec.Error = "exit unknown"
	}
	_ = silentlog.Write(rec, silentOptions(n.Cwd))
}

func applyVerdict(rec *silentlog.Record, r precheck.Result, bypass string) {
	switch r.Action {
	case "hardblock", "catch":
		rec.Verdict = "catch"
		if r.Action == "hardblock" {
			rec.Verdict = "hardblock"
		} else if bypass != "" {
			rec.Verdict = "bypassed"
		}
		rec.Rule = r.Case
		rec.Reason = r.Message
		if rec.Verdict == "bypassed" {
			rec.Reason = "bypass: " + bypass + " | " + r.Message
		}
		rec.CatchID = "would-" + randHex(8)
	}
}

// ToolNote is one command text sent through a tool that is not a shell on
// this host (such as AWS SSM or a remote command runner on another machine).
// It is judged and logged only; the tool's own checks decide whether it runs.
type ToolNote struct {
	Note
	// Kind names the tool, e.g. aws-ssm or remote-cmd.
	Kind string
	// Target is the instance or computer the text runs on.
	Target string
	// Shell is "sh" for a POSIX shell, otherwise cmd or PowerShell.
	Shell string
	Text  string
}

// NoteTool logs the would-be verdict for a tool's command text. It returns
// immediately and never affects the tool call.
func NoteTool(n ToolNote) {
	go func() {
		defer func() { _ = recover() }()
		_ = WriteTool(n)
	}()
}

// WriteTool is NoteTool, synchronous. The error is for the caller's log;
// a tool call must not depend on it.
func WriteTool(n ToolNote) error {
	return silentlog.Write(ToolRecord(n), silentOptions(n.Cwd))
}

// ToolRecord is the silent-log record NoteTool writes.
func ToolRecord(n ToolNote) silentlog.Record {
	rec := silentlog.Record{
		SessionID: n.SessionID,
		TurnID:    n.TurnID,
		Surface:   n.Surface,
		Sender:    n.Sender,
		Trust:     n.Trust,
		Cwd:       n.Cwd,
		Raw:       n.Text,
		Argv:      []string{n.Kind, n.Target},
		Layer:     "tool",
		Verdict:   "pass",
	}
	var r precheck.Result
	if n.Shell == "sh" {
		r = precheck.ScanAt(n.Text, "/", "/home/remote-user")
		if r.Action == "allow" {
			if why, ok := precheck.RemoteDestructive(n.Text); ok {
				r = precheck.Result{Action: "catch", Case: "remote", Message: "Shell Spotter: would " + why + " on " + n.Target + "."}
			}
		}
	} else {
		r = precheck.ScanWindows(n.Text)
	}
	applyVerdict(&rec, r, "")
	return rec
}

// SilentLogPath is the silent log this process writes for cwd.
func SilentLogPath(cwd string) string {
	return silentOptions(cwd).Path
}

func silentOptions(cwd string) silentlog.Options {
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	home, _ := os.UserHomeDir()
	cfg, _ := config.Load(config.DefaultLocations(cwd))
	path := envx.Get("SILENT_LOG")
	if path == "" && testing.Testing() {
		// A go test binary never writes the live log. Tests that want a
		// log set SPOTTER_SH_SILENT_LOG.
		return silentlog.Options{}
	}
	if path == "" {
		path = cfg.Log.SilentPath
	}
	if path == "" && home != "" {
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
	return silentlog.Options{Path: path, MaxBytes: maxBytes, MaxAge: age}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
