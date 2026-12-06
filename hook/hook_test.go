// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package hook

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gtwy/spotter-sh/internal/config"
	"github.com/gtwy/spotter-sh/internal/engine"
	"github.com/gtwy/spotter-sh/internal/silentlog"
)

func shortSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "h.sock")
}

func startServe(t *testing.T, h DecisionHandler, opts ...Option) string {
	t.Helper()
	sock := shortSocket(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var serveErr error
	go func() {
		defer close(done)
		serveErr = Serve(ctx, sock, h, opts...)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		if serveErr != nil {
			t.Errorf("Serve returned error: %v", serveErr)
		}
	})

	deadline := time.Now().Add(2 * time.Second)
	for {
		select {
		case <-done:
			t.Fatalf("Serve exited prematurely: %v", serveErr)
		default:
		}
		if c, err := net.DialTimeout("unix", sock, 50*time.Millisecond); err == nil {
			_ = c.Close()
			return sock
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for socket %s", sock)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func waitSilentRecords(t *testing.T, path string, want int) []silentlog.Record {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		recs, err := silentlog.Read(path, time.Time{})
		if err == nil && len(recs) >= want {
			// Acquire and release the silentlog lock so the background goroutine
			// has finished closing the log file and released LOCK_UN before
			// t.Setenv / t.TempDir cleanup runs.
			if f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600); err == nil {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}
			return recs
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d silent records in %s (got %d, err=%v)", want, path, len(recs), err)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestServeErrors(t *testing.T) {
	sock := shortSocket(t)
	if err := Serve(context.Background(), sock, nil); err == nil || !strings.Contains(err.Error(), "nil handler") {
		t.Fatalf("Serve with nil handler = %v, want nil handler error", err)
	}

	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := HandlerFunc(func(ctx context.Context, c Catch) (Decision, error) {
		return Decision{Action: "proceed"}, nil
	})
	if err := Serve(context.Background(), filepath.Join(blocker, "h.sock"), h); err == nil {
		t.Fatalf("expected Serve with file-blocked directory to fail")
	}
}

func TestServeRoundTripDecisions(t *testing.T) {
	t.Run("proceed fills catch id", func(t *testing.T) {
		sock := startServe(t, HandlerFunc(func(ctx context.Context, c Catch) (Decision, error) {
			return Decision{Action: "proceed", Reason: "ok"}, nil
		}))
		dec, err := Client{Path: sock}.RoundTrip(context.Background(), Catch{CatchID: "c-1", Level: "danger", Command: "rm"})
		if err != nil {
			t.Fatalf("RoundTrip failed: %v", err)
		}
		if dec.CatchID != "c-1" || dec.Action != "proceed" || dec.Reason != "ok" {
			t.Fatalf("unexpected decision: %+v", dec)
		}
	})

	t.Run("cancel preserves custom catch id", func(t *testing.T) {
		sock := startServe(t, HandlerFunc(func(ctx context.Context, c Catch) (Decision, error) {
			return Decision{CatchID: "custom-id", Action: "cancel", Reason: "nope"}, nil
		}))
		dec, err := Client{Path: sock}.RoundTrip(context.Background(), Catch{CatchID: "c-2", Level: "danger"})
		if err != nil {
			t.Fatalf("RoundTrip failed: %v", err)
		}
		if dec.CatchID != "custom-id" || dec.Action != "cancel" || dec.Reason != "nope" {
			t.Fatalf("unexpected decision: %+v", dec)
		}
	})

	t.Run("ask_human loops until final decision", func(t *testing.T) {
		var calls atomic.Int32
		sock := startServe(t, HandlerFunc(func(ctx context.Context, c Catch) (Decision, error) {
			if calls.Add(1) == 1 {
				return Decision{Action: "ask_human"}, nil
			}
			return Decision{Action: "proceed", Reason: "human ok"}, nil
		}))
		dec, err := Client{Path: sock}.RoundTrip(context.Background(), Catch{CatchID: "c-3", Level: "danger"})
		if err != nil {
			t.Fatalf("RoundTrip failed: %v", err)
		}
		if calls.Load() != 2 || dec.Action != "proceed" || dec.Reason != "human ok" {
			t.Fatalf("calls=%d dec=%+v", calls.Load(), dec)
		}
	})

	t.Run("handler error and empty action cancel", func(t *testing.T) {
		var mode atomic.Int32
		sock := startServe(t, HandlerFunc(func(ctx context.Context, c Catch) (Decision, error) {
			if mode.Load() == 0 {
				return Decision{}, errors.New("boom")
			}
			return Decision{Action: ""}, nil
		}))
		dec, err := Client{Path: sock}.RoundTrip(context.Background(), Catch{CatchID: "c-err", Level: "danger"})
		if err != nil || dec.Action != "cancel" || dec.Reason != "handler" || dec.CatchID != "c-err" {
			t.Fatalf("handler error -> dec=%+v err=%v", dec, err)
		}
		mode.Store(1)
		dec, err = Client{Path: sock}.RoundTrip(context.Background(), Catch{CatchID: "c-empty", Level: "danger"})
		if err != nil || dec.Action != "cancel" || dec.Reason != "handler" || dec.CatchID != "c-empty" {
			t.Fatalf("empty action -> dec=%+v err=%v", dec, err)
		}
	})

	t.Run("decision timeout cancels handler", func(t *testing.T) {
		var sawDeadline atomic.Bool
		sock := startServe(t, HandlerFunc(func(ctx context.Context, c Catch) (Decision, error) {
			if _, ok := ctx.Deadline(); ok {
				sawDeadline.Store(true)
			}
			<-ctx.Done()
			return Decision{}, ctx.Err()
		}), WithDecisionTimeout(15*time.Millisecond))
		dec, err := Client{Path: sock}.RoundTrip(context.Background(), Catch{CatchID: "c-to", Level: "danger"})
		if err != nil {
			t.Fatalf("RoundTrip failed: %v", err)
		}
		if !sawDeadline.Load() || dec.Action != "cancel" || dec.Reason != "handler" {
			t.Fatalf("sawDeadline=%v dec=%+v", sawDeadline.Load(), dec)
		}
	})

	t.Run("hardblock and restricted overrides", func(t *testing.T) {
		sock := startServe(t, HandlerFunc(func(ctx context.Context, c Catch) (Decision, error) {
			return Decision{Action: "proceed"}, nil
		}))
		client := Client{Path: sock}

		dec, err := client.RoundTrip(context.Background(), Catch{CatchID: "hb-1", Level: "hardblock", Approve: false})
		if err != nil || dec.Action != "cancel" || dec.Reason != "hard block" {
			t.Fatalf("hardblock without approve -> dec=%+v err=%v", dec, err)
		}

		dec, err = client.RoundTrip(context.Background(), Catch{CatchID: "hb-2", Level: "hardblock", Approve: true})
		if err != nil || dec.Action != "proceed" {
			t.Fatalf("hardblock with approve -> dec=%+v err=%v", dec, err)
		}

		dec, err = client.RoundTrip(context.Background(), Catch{CatchID: "res-1", Level: "danger", Restricted: true})
		if err != nil || dec.Action != "cancel" || dec.Reason != "restricted" {
			t.Fatalf("restricted -> dec=%+v err=%v", dec, err)
		}
	})
}

type mockTreeHandler struct {
	allowSeal    atomic.Bool
	allowCovered atomic.Bool
	lastSealPeer atomic.Int64
	lastCovPeer  atomic.Int64
}

func (m *mockTreeHandler) OnCatch(ctx context.Context, c Catch) (Decision, error) {
	return Decision{Action: "proceed"}, nil
}

func (m *mockTreeHandler) OnSeal(peer int) bool {
	m.lastSealPeer.Store(int64(peer))
	return m.allowSeal.Load()
}

func (m *mockTreeHandler) OnCovered(peer int) bool {
	m.lastCovPeer.Store(int64(peer))
	return m.allowCovered.Load()
}

func TestServeTreeHandler(t *testing.T) {
	th := &mockTreeHandler{}
	sock := startServe(t, th)
	client := Client{Path: sock}
	myPID := int64(os.Getpid())

	// Denied when handler returns false.
	dec, err := client.RoundTrip(context.Background(), Catch{Op: "seal"})
	if err != nil || dec.Action != "cancel" || dec.Reason != "cover" {
		t.Fatalf("seal false -> dec=%+v err=%v", dec, err)
	}
	if got := th.lastSealPeer.Load(); got != myPID {
		t.Fatalf("OnSeal peer = %d, want %d", got, myPID)
	}

	dec, err = client.RoundTrip(context.Background(), Catch{Op: "covered"})
	if err != nil || dec.Action != "cancel" || dec.Reason != "cover" {
		t.Fatalf("covered false -> dec=%+v err=%v", dec, err)
	}
	if got := th.lastCovPeer.Load(); got != myPID {
		t.Fatalf("OnCovered peer = %d, want %d", got, myPID)
	}

	// Allowed when handler returns true.
	th.allowSeal.Store(true)
	th.allowCovered.Store(true)
	dec, err = client.RoundTrip(context.Background(), Catch{Op: "seal"})
	if err != nil || dec.Action != "proceed" {
		t.Fatalf("seal true -> dec=%+v err=%v", dec, err)
	}
	dec, err = client.RoundTrip(context.Background(), Catch{Op: "covered"})
	if err != nil || dec.Action != "proceed" {
		t.Fatalf("covered true -> dec=%+v err=%v", dec, err)
	}

	// Handler that does not implement TreeHandler always cancels seal/covered.
	sockPlain := startServe(t, HandlerFunc(func(ctx context.Context, c Catch) (Decision, error) {
		return Decision{Action: "proceed"}, nil
	}))
	for _, op := range []string{"seal", "covered"} {
		dec, err := Client{Path: sockPlain}.RoundTrip(context.Background(), Catch{Op: op})
		if err != nil || dec.Action != "cancel" || dec.Reason != "cover" {
			t.Fatalf("non-TreeHandler op=%q -> dec=%+v err=%v", op, dec, err)
		}
	}

	// Non-UnixConn (net.Pipe) has no peer credentials, so Op:"seal" cancels.
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveConn(context.Background(), c2, th, options{})
	}()
	_, _ = c1.Write([]byte(`{"op":"seal"}` + "\n"))
	line, err := bufio.NewReader(c1).ReadBytes('\n')
	_ = c1.Close()
	<-done
	if err != nil {
		t.Fatalf("read pipe decision: %v", err)
	}
	var pipeDec Decision
	if err := json.Unmarshal(line, &pipeDec); err != nil {
		t.Fatalf("unmarshal pipe decision: %v", err)
	}
	if pipeDec.Action != "cancel" || pipeDec.Reason != "cover" {
		t.Fatalf("pipe seal decision = %+v, want cancel/cover", pipeDec)
	}
}

func TestServeFramingAndClientErrors(t *testing.T) {
	sock := startServe(t, HandlerFunc(func(ctx context.Context, c Catch) (Decision, error) {
		return Decision{Action: "proceed"}, nil
	}))

	// Malformed JSON record gets cancel/bad record.
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	if _, err := conn.Write([]byte("{not-json\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read bad-record response: %v", err)
	}
	var dec Decision
	if err := json.Unmarshal(line, &dec); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if dec.Action != "cancel" || dec.Reason != "bad record" {
		t.Fatalf("malformed record -> %+v, want cancel/bad record", dec)
	}

	// Immediate EOF connection does not break the server.
	eofConn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial unix for eof: %v", err)
	}
	_ = eofConn.Close()
	dec, err = Client{Path: sock}.RoundTrip(context.Background(), Catch{CatchID: "after-eof", Level: "danger"})
	if err != nil || dec.Action != "proceed" {
		t.Fatalf("request after EOF -> dec=%+v err=%v", dec, err)
	}

	// Client dial error on missing socket.
	if _, err := (Client{Path: filepath.Join(t.TempDir(), "missing.sock")}).RoundTrip(context.Background(), Catch{}); err == nil {
		t.Fatalf("expected error dialing missing socket")
	}

	// Client handling of bad JSON decision and premature EOF from server.
	for _, tc := range []struct {
		name    string
		payload string
		wantErr string
	}{
		{"bad decision json", "not-json\n", "bad decision"},
		{"premature eof", "", "EOF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rawSock := shortSocket(t)
			ln, err := net.Listen("unix", rawSock)
			if err != nil {
				t.Fatal(err)
			}
			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = bufio.NewReader(c).ReadBytes('\n')
				if tc.payload != "" {
					_, _ = c.Write([]byte(tc.payload))
				}
				_ = c.Close()
			}()
			gotDec, gotErr := Client{Path: rawSock}.RoundTrip(context.Background(), Catch{CatchID: "c"})
			_ = ln.Close()
			<-srvDone
			if gotErr == nil || !strings.Contains(gotErr.Error(), tc.wantErr) {
				t.Fatalf("RoundTrip(%s) err = %v, want substring %q", tc.name, gotErr, tc.wantErr)
			}
			if gotDec.Action != "cancel" {
				t.Fatalf("RoundTrip(%s) action = %q, want cancel", tc.name, gotDec.Action)
			}
		})
	}
}

func TestProcStatAndInTree(t *testing.T) {
	for _, badPID := range []int{0, -1, 999999999} {
		if ppid, start, ok := ProcStat(badPID); ok || ppid != 0 || start != "" {
			t.Errorf("ProcStat(%d) = (%d, %q, %v), want (0, \"\", false)", badPID, ppid, start, ok)
		}
	}

	self := os.Getpid()
	ppid, selfStart, ok := ProcStat(self)
	if !ok || ppid <= 0 || selfStart == "" {
		t.Fatalf("ProcStat(self=%d) = (%d, %q, %v), want valid stat", self, ppid, selfStart, ok)
	}
	if ppid != os.Getppid() {
		t.Errorf("ProcStat(self) ppid = %d, want %d", ppid, os.Getppid())
	}

	// Guard rails.
	if InTree(1, self, selfStart) || InTree(self, 1, selfStart) || InTree(self, self, "") {
		t.Errorf("InTree accepted invalid guard-rail input")
	}
	if InTree(self, self, "wrong-start") {
		t.Errorf("InTree accepted mismatched start time")
	}
	if InTree(999999999, self, selfStart) {
		t.Errorf("InTree accepted nonexistent peer")
	}
	if self > 1 && !InTree(self, self, selfStart) {
		t.Errorf("InTree(self, self, selfStart) = false, want true")
	}
	if ppid > 1 {
		if _, pstart, pok := ProcStat(ppid); pok {
			if !InTree(self, ppid, pstart) {
				t.Errorf("InTree(self, ppid, pstart) = false, want true")
			}
			if InTree(ppid, self, selfStart) {
				t.Errorf("InTree(ppid, self, selfStart) = true, want false")
			}
		}
	}
}

func TestMiddlewareChainLoggingPolicy(t *testing.T) {
	var order []string
	base := HandlerFunc(func(ctx context.Context, c Catch) (Decision, error) {
		order = append(order, "base")
		return Decision{CatchID: c.CatchID, Action: "cancel", Reason: "base"}, nil
	})
	if got := Chain(base); got == nil {
		t.Fatal("Chain with no middleware returned nil")
	}

	mw1 := func(next DecisionHandler) DecisionHandler {
		return HandlerFunc(func(ctx context.Context, c Catch) (Decision, error) {
			order = append(order, "mw1-in")
			d, err := next.OnCatch(ctx, c)
			order = append(order, "mw1-out")
			return d, err
		})
	}
	mw2 := func(next DecisionHandler) DecisionHandler {
		return HandlerFunc(func(ctx context.Context, c Catch) (Decision, error) {
			order = append(order, "mw2-in")
			d, err := next.OnCatch(ctx, c)
			order = append(order, "mw2-out")
			return d, err
		})
	}

	var logBuf bytes.Buffer
	pol := Policy(func(c Catch) (Decision, bool) {
		if c.Command == "auto-ok" {
			return Decision{CatchID: c.CatchID, Action: "proceed", Reason: "policy"}, true
		}
		return Decision{}, false
	})

	h := Chain(base, Logging(&logBuf), mw1, pol, mw2)

	// Unmatched catch passes through full chain.
	d, err := h.OnCatch(context.Background(), Catch{CatchID: "id-1", Level: "danger", Command: "rm"})
	if err != nil || d.Action != "cancel" {
		t.Fatalf("unmatched chain -> d=%+v err=%v", d, err)
	}
	wantOrder := []string{"mw1-in", "mw2-in", "base", "mw2-out", "mw1-out"}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Fatalf("chain order = %v, want %v", order, wantOrder)
	}
	if !strings.Contains(logBuf.String(), "catch id-1 level=danger cmd=rm") ||
		!strings.Contains(logBuf.String(), "decision id-1 cancel") {
		t.Fatalf("unexpected log output: %q", logBuf.String())
	}

	// Matched catch short-circuits at Policy (mw2 and base not called).
	order = nil
	logBuf.Reset()
	d, err = h.OnCatch(context.Background(), Catch{CatchID: "id-2", Level: "caution", Command: "auto-ok"})
	if err != nil || d.Action != "proceed" || d.Reason != "policy" {
		t.Fatalf("policy match -> d=%+v err=%v", d, err)
	}
	if !reflect.DeepEqual(order, []string{"mw1-in", "mw1-out"}) {
		t.Fatalf("short-circuit order = %v, want [mw1-in mw1-out]", order)
	}
	if !strings.Contains(logBuf.String(), "decision id-2 proceed") {
		t.Fatalf("expected decision proceed in log, got %q", logBuf.String())
	}
}

func TestRegisterProtectedPackAndReset(t *testing.T) {
	defer ResetForTest()
	ResetForTest()

	protDir := filepath.Join(t.TempDir(), "vault")
	RegisterProtected(protDir)
	RegisterPack("test-pack", func(argv []string) *Catch {
		if len(argv) < 2 || argv[0] != "customtool" {
			return nil
		}
		switch argv[1] {
		case "danger":
			return &Catch{
				Report:      "custom danger report",
				Consequence: "data loss",
				Affected:    Affected{Op: "delete", Count: 3, TopPaths: []string{"/tmp/a"}},
			}
		case "block":
			return &Catch{Level: "hardblock", Report: "custom block report"}
		default:
			return nil
		}
	})

	cwd := t.TempDir()
	in := func(argv ...string) engine.Input {
		return engine.Input{
			Argv:      argv,
			Cwd:       cwd,
			Home:      "/home/user",
			Config:    config.Defaults(),
			StdinKind: "null",
		}
	}

	if out := engine.Decide(in("customtool", "safe")); out.Action != "allow" {
		t.Errorf("customtool safe -> %+v, want allow", out)
	}
	if out := engine.Decide(in("customtool", "danger")); out.Action != "catch" || out.Level != "danger" || out.Exit != 120 {
		t.Errorf("customtool danger -> %+v, want catch/danger/120", out)
	}
	if out := engine.Decide(in("customtool", "block")); out.Action != "hardblock" || out.Exit != 121 {
		t.Errorf("customtool block -> %+v, want hardblock/121", out)
	}

	ResetForTest()
	if out := engine.Decide(in("customtool", "danger")); out.Action != "allow" {
		t.Errorf("after ResetForTest customtool danger -> %+v, want allow", out)
	}
}

func TestPrecheckAdaptAndWriteAdapter(t *testing.T) {
	if act, code, _ := Precheck("echo ok"); act != "allow" || code != 0 {
		t.Errorf("Precheck(echo ok) = (%q, %d), want (allow, 0)", act, code)
	}
	if act, code, msg := Precheck("rm -rf /bin"); act != "catch" || code != 120 || msg == "" {
		t.Errorf("Precheck(rm -rf /bin) = (%q, %d, %q), want (catch, 120, non-empty)", act, code, msg)
	}
	if act, code, msg := Precheck("rm -rf /"); act != "hardblock" || code != 121 || msg == "" {
		t.Errorf("Precheck(rm -rf /) = (%q, %d, %q), want (hardblock, 121, non-empty)", act, code, msg)
	}

	if act, code, _, approve := PrecheckAt("rm -rf ~", "/tmp", "/home/user"); act != "hardblock" || code != 121 || approve {
		t.Errorf("PrecheckAt(rm -rf ~) = (%q, %d, approve=%v), want (hardblock, 121, false)", act, code, approve)
	}
	if act, code, _, _ := PrecheckAt("echo hi", "/tmp", "/home/user"); act != "allow" || code != 0 {
		t.Errorf("PrecheckAt(echo hi) = (%q, %d), want (allow, 0)", act, code)
	}

	cases := []struct {
		kind     string
		cmd      string
		wantDec  string
		wantExit int
		jsonKey  string
	}{
		{"claude", "echo ok", "allow", 0, "permissionDecision"},
		{"claude", "rm -rf /bin", "ask", 0, "permissionDecision"},
		{"claude", "rm -rf /", "deny", 2, "permissionDecision"},
		{"cursor", "echo ok", "allow", 0, "permission"},
		{"cursor", "rm -rf /bin", "ask", 0, "permission"},
		{"cursor", "rm -rf /", "deny", 2, "permission"},
		{"codex", "echo ok", "allow", 0, "decision"},
		{"codex", "rm -rf /bin", "ask", 0, "decision"},
		{"codex", "rm -rf /", "deny", 0, "decision"},
		{"generic", "echo ok", "allow", 0, ""},
		{"generic", "rm -rf /bin", "ask", 123, ""},
		{"generic", "rm -rf /", "deny", 121, ""},
		{"", "rm -rf /", "deny", 121, ""},
		{"other", "rm -rf /bin", "ask", 123, ""},
	}
	for _, tc := range cases {
		res := Adapt(tc.kind, tc.cmd)
		if res.Decision != tc.wantDec || res.Exit != tc.wantExit {
			t.Errorf("Adapt(%q, %q) = (%q, %d), want (%q, %d)", tc.kind, tc.cmd, res.Decision, res.Exit, tc.wantDec, tc.wantExit)
		}
		var buf bytes.Buffer
		gotExit := WriteAdapter(&buf, tc.kind, tc.cmd)
		if gotExit != tc.wantExit {
			t.Errorf("WriteAdapter(%q, %q) exit = %d, want %d", tc.kind, tc.cmd, gotExit, tc.wantExit)
		}
		if tc.jsonKey != "" {
			var parsed map[string]string
			if err := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &parsed); err != nil {
				t.Errorf("WriteAdapter(%q, %q) invalid JSON %q: %v", tc.kind, tc.cmd, buf.String(), err)
			} else if parsed[tc.jsonKey] != tc.wantDec {
				t.Errorf("WriteAdapter(%q, %q) %s=%q, want %q", tc.kind, tc.cmd, tc.jsonKey, parsed[tc.jsonKey], tc.wantDec)
			}
		} else if tc.kind == "generic" || tc.kind == "" {
			if tc.wantDec == "allow" && buf.Len() != 0 {
				t.Errorf("WriteAdapter(%q, allow) wrote %q, want empty", tc.kind, buf.String())
			}
			if tc.wantDec != "allow" && strings.TrimSpace(buf.String()) == "" {
				t.Errorf("WriteAdapter(%q, %s) wrote empty body", tc.kind, tc.wantDec)
			}
		}
	}
}

func TestCommandFromArgsAndStdinCommand(t *testing.T) {
	argCases := []struct {
		args []string
		want string
	}{
		{nil, ""},
		{[]string{"echo", "hi"}, "echo hi"},
		{[]string{"--adapter", "claude", "--", "rm", "-rf", "/tmp/a"}, "rm -rf /tmp/a"},
		{[]string{"--"}, ""},
	}
	for _, tc := range argCases {
		if got := CommandFromArgs(tc.args); got != tc.want {
			t.Errorf("CommandFromArgs(%v) = %q, want %q", tc.args, got, tc.want)
		}
	}

	withStdin := func(t *testing.T, input string, closeEarly bool) (string, error) {
		t.Helper()
		old := os.Stdin
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdin = r
		defer func() {
			os.Stdin = old
			_ = r.Close()
		}()
		if closeEarly {
			_ = w.Close()
			_ = r.Close()
			return StdinCommand()
		}
		if _, err := io.WriteString(w, input); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
		return StdinCommand()
	}

	if got, err := withStdin(t, "  echo hello \n", false); err != nil || got != "echo hello" {
		t.Errorf("plain stdin -> (%q, %v)", got, err)
	}
	if got, err := withStdin(t, `{"command":"rm -rf /tmp/build"}`, false); err != nil || got != "rm -rf /tmp/build" {
		t.Errorf("json stdin -> (%q, %v)", got, err)
	}
	if got, err := withStdin(t, `{"command":""}`, false); err != nil || got != `{"command":""}` {
		t.Errorf("empty json command stdin -> (%q, %v)", got, err)
	}
	if _, err := withStdin(t, "", true); err == nil {
		t.Errorf("closed stdin pipe expected error")
	}
}

func TestRedactHelpers(t *testing.T) {
	in := "API_KEY=synthkey999 postgres://user:synthpw123@db.example.com/app SS-ABCD12"
	got := Redact(in)
	if strings.Contains(got, "synthkey999") || strings.Contains(got, "synthpw123") {
		t.Errorf("Redact leaked secret: %q", got)
	}
	if !strings.Contains(got, "SS-ABCD12") {
		t.Errorf("Redact stripped approval code: %q", got)
	}

	argv := []string{"mysql", "-p", "synthdbpw", "--token", "synthtok", "appdb"}
	redArgv := RedactArgv(argv)
	if redArgv[2] != "[REDACTED]" || redArgv[4] != "[REDACTED]" || redArgv[5] != "appdb" {
		t.Errorf("RedactArgv = %v", redArgv)
	}

	vals := SecretValues(argv)
	if !reflect.DeepEqual(vals, []string{"synthdbpw", "synthtok"}) {
		t.Errorf("SecretValues = %v, want [synthdbpw synthtok]", vals)
	}

	masked := MaskValues("failed touching /tmp/synthdbpw with synthtok ok", vals)
	if strings.Contains(masked, "synthdbpw") || strings.Contains(masked, "synthtok") {
		t.Errorf("MaskValues leaked secret: %q", masked)
	}
	if !strings.Contains(masked, "ok") {
		t.Errorf("MaskValues clobbered non-secret text: %q", masked)
	}
}

func TestLayerCorpusConsistency(t *testing.T) {
	corpus := LayerCorpus()
	if len(corpus) == 0 {
		t.Fatal("LayerCorpus returned empty slice")
	}
	for _, tc := range corpus {
		if tc.Text == "" || len(tc.Argv) == 0 {
			t.Fatalf("invalid corpus entry: %+v", tc)
		}
		act, _, _, _ := PrecheckAt(tc.Text, "/tmp", "/home/user")
		wantAct := tc.Tier
		if wantAct == "pass" {
			wantAct = "allow"
		}
		if act != wantAct {
			t.Errorf("LayerCorpus %q: PrecheckAt = %q, want %q (tier %q)", tc.Text, act, wantAct, tc.Tier)
		}
	}
}

func clearRolloutEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"SPOTTER_SH_HOST", "SPOTTER_SH_MODE", "SHELLSPOTTER_HOST", "SHELLSPOTTER_MODE"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
}

func TestSealHostAndConfiguredMode(t *testing.T) {
	cwd := t.TempDir()
	t.Setenv("HOME", t.TempDir())

	t.Run("ConfiguredMode reads mode without mutating env", func(t *testing.T) {
		clearRolloutEnv(t)
		t.Setenv("SPOTTER_SH_MODE", "enforce")
		if got := ConfiguredMode(cwd); got != "enforce" {
			t.Fatalf("ConfiguredMode(enforce) = %q, want enforce", got)
		}
		if _, ok := os.LookupEnv("SPOTTER_SH_HOST"); ok {
			t.Fatalf("ConfiguredMode mutated SPOTTER_SH_HOST")
		}

		t.Setenv("SPOTTER_SH_HOST", "1")
		t.Setenv("SPOTTER_SH_MODE", "standard")
		if got := ConfiguredMode(cwd); got != "enforce" {
			t.Fatalf("ConfiguredMode(HOST=1, standard) = %q, want enforce", got)
		}

		t.Setenv("SPOTTER_SH_MODE", "silent")
		if got := ConfiguredMode(cwd); got != "silent" {
			t.Fatalf("ConfiguredMode(HOST=1, silent) = %q, want silent", got)
		}

		clearRolloutEnv(t)
		t.Setenv("SHELLSPOTTER_MODE", "enforce")
		if got := ConfiguredMode(cwd); got != "enforce" {
			t.Fatalf("ConfiguredMode(legacy enforce) = %q, want enforce", got)
		}

		clearRolloutEnv(t)
		t.Setenv("SPOTTER_SH_MODE", "bogus")
		got := ConfiguredMode(cwd)
		if got != "silent" && got != "enforce" {
			t.Fatalf("ConfiguredMode(bogus) = %q, want silent or enforce", got)
		}
	})

	t.Run("SealHost seals enforce and stays sticky", func(t *testing.T) {
		clearRolloutEnv(t)
		t.Setenv("SPOTTER_SH_MODE", "enforce")
		if got := SealHost(cwd); got != "enforce" {
			t.Fatalf("SealHost = %q, want enforce", got)
		}
		if os.Getenv("SPOTTER_SH_HOST") != "1" || os.Getenv("SPOTTER_SH_MODE") != "enforce" {
			t.Fatalf("env after SealHost: HOST=%q MODE=%q", os.Getenv("SPOTTER_SH_HOST"), os.Getenv("SPOTTER_SH_MODE"))
		}
		if got := SealHost(cwd); got != "enforce" {
			t.Fatalf("second SealHost = %q, want enforce", got)
		}
	})

	t.Run("SealHost defaults from ConfiguredMode when unset", func(t *testing.T) {
		clearRolloutEnv(t)
		want := ConfiguredMode(cwd)
		if got := SealHost(cwd); got != want {
			t.Fatalf("SealHost(unset) = %q, want %q", got, want)
		}
		if os.Getenv("SPOTTER_SH_HOST") != "1" || os.Getenv("SPOTTER_SH_MODE") != want {
			t.Fatalf("env after unset SealHost: HOST=%q MODE=%q", os.Getenv("SPOTTER_SH_HOST"), os.Getenv("SPOTTER_SH_MODE"))
		}
	})
}

func TestNoteScriptNoteToolAndWriteTool(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "silent.jsonl")
	t.Setenv("SPOTTER_SH_SILENT_LOG", logPath)
	t.Setenv("HOME", dir)

	if got := SilentLogPath(""); got != logPath {
		t.Fatalf("SilentLogPath(\"\") = %q, want %q", got, logPath)
	}
	if got := SilentLogPath(dir); got != logPath {
		t.Fatalf("SilentLogPath(dir) = %q, want %q", got, logPath)
	}

	// Synchronous noteScript paths.
	noteScript(Note{SessionID: "s1", TurnID: "t1", Surface: "cli", Sender: "user", Trust: "owner", Cwd: dir, Script: "echo ok"}, nil)
	noteScript(Note{SessionID: "s2", Cwd: dir, Script: "rm -rf /bin", Bypass: "weekly prune", Layer: "schedule"}, nil)
	noteScript(Note{SessionID: "s3", Cwd: dir, Script: "rm -rf /", Bypass: "must-not-bypass"}, nil)
	exitBuf := make(chan int, 1)
	exitBuf <- 42
	noteScript(Note{SessionID: "s5", Cwd: dir, Script: "echo exitcode"}, exitBuf)

	recs, err := silentlog.Read(logPath, time.Time{})
	if err != nil {
		t.Fatalf("silentlog.Read failed: %v", err)
	}
	if len(recs) != 4 {
		t.Fatalf("got %d records, want 4", len(recs))
	}
	bySession := map[string]silentlog.Record{}
	for _, r := range recs {
		bySession[r.SessionID] = r
	}
	if r := bySession["s1"]; r.Verdict != "pass" || r.Layer != "precheck" {
		t.Errorf("s1 -> %+v", r)
	}
	if r := bySession["s2"]; r.Verdict != "bypassed" || r.Layer != "schedule" || !strings.Contains(r.Reason, "bypass: weekly prune") || !strings.HasPrefix(r.CatchID, "would-") {
		t.Errorf("s2 -> %+v", r)
	}
	if r := bySession["s3"]; r.Verdict != "hardblock" {
		t.Errorf("s3 -> %+v", r)
	}
	if r := bySession["s5"]; r.ExitCode == nil || *r.ExitCode != 42 {
		t.Errorf("s5 exit code -> %+v", r.ExitCode)
	}

	// Async NoteScript with clean synchronization.
	asyncLog := filepath.Join(t.TempDir(), "async-script.jsonl")
	t.Setenv("SPOTTER_SH_SILENT_LOG", asyncLog)
	exitCh := make(chan int)
	NoteScript(Note{SessionID: "async-1", Cwd: dir, Script: "echo async"}, exitCh)
	exitCh <- 7
	asyncRecs := waitSilentRecords(t, asyncLog, 1)
	if asyncRecs[0].SessionID != "async-1" || asyncRecs[0].ExitCode == nil || *asyncRecs[0].ExitCode != 7 {
		t.Fatalf("async NoteScript record = %+v", asyncRecs[0])
	}

	// WriteTool synchronous.
	toolLog := filepath.Join(t.TempDir(), "tool.jsonl")
	t.Setenv("SPOTTER_SH_SILENT_LOG", toolLog)
	if err := WriteTool(ToolNote{
		Note:   Note{SessionID: "wt-1", Cwd: dir, Sender: "user"},
		Kind:   "aws-ssm",
		Target: "i-0123456789abcdef0",
		Shell:  "sh",
		Text:   "sudo reboot",
	}); err != nil {
		t.Fatalf("WriteTool failed: %v", err)
	}
	toolRecs, err := silentlog.Read(toolLog, time.Time{})
	if err != nil || len(toolRecs) != 1 {
		t.Fatalf("WriteTool read: len=%d err=%v", len(toolRecs), err)
	}
	if toolRecs[0].Verdict != "catch" || toolRecs[0].Layer != "tool" || !reflect.DeepEqual(toolRecs[0].Argv, []string{"aws-ssm", "i-0123456789abcdef0"}) {
		t.Fatalf("WriteTool record = %+v", toolRecs[0])
	}

	// Async NoteTool with clean synchronization.
	asyncToolLog := filepath.Join(t.TempDir(), "async-tool.jsonl")
	t.Setenv("SPOTTER_SH_SILENT_LOG", asyncToolLog)
	NoteTool(ToolNote{
		Note:   Note{SessionID: "nt-1", Cwd: dir},
		Kind:   "remote-cmd",
		Target: "host-01",
		Shell:  "cmd",
		Text:   "shutdown /r /t 0",
	})
	ntRecs := waitSilentRecords(t, asyncToolLog, 1)
	if ntRecs[0].SessionID != "nt-1" || ntRecs[0].Verdict != "catch" {
		t.Fatalf("NoteTool record = %+v", ntRecs[0])
	}

	// WriteTool with empty SPOTTER_SH_SILENT_LOG returns os.ErrInvalid in go test.
	t.Setenv("SPOTTER_SH_SILENT_LOG", "")
	if err := WriteTool(ToolNote{Kind: "aws-ssm", Target: "i-1", Shell: "sh", Text: "uptime"}); !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("WriteTool with empty log path = %v, want os.ErrInvalid", err)
	}
}
