// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package codes

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEnsureKeyAndKeyReadable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	store := Store{Dir: dir}

	if err := store.KeyReadable(); err == nil {
		t.Fatalf("expected error for missing key")
	}

	if err := EnsureKey(dir); err != nil {
		t.Fatalf("EnsureKey failed: %v", err)
	}
	if err := store.KeyReadable(); err != nil {
		t.Fatalf("KeyReadable failed after EnsureKey: %v", err)
	}
	key1, err := os.ReadFile(store.keyPath())
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if len(key1) != 32 {
		t.Fatalf("key length = %d, want 32", len(key1))
	}

	// EnsureKey is idempotent and must not overwrite an existing key.
	if err := EnsureKey(dir); err != nil {
		t.Fatalf("second EnsureKey failed: %v", err)
	}
	key2, err := os.ReadFile(store.keyPath())
	if err != nil {
		t.Fatalf("re-read key: %v", err)
	}
	if !bytes.Equal(key1, key2) {
		t.Fatalf("second EnsureKey modified existing key")
	}

	// Short key is rejected; 16-byte key is accepted.
	if err := os.WriteFile(store.keyPath(), bytes.Repeat([]byte("a"), 15), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.KeyReadable(); err == nil || !strings.Contains(err.Error(), "short") {
		t.Fatalf("KeyReadable on 15-byte key = %v, want short-key error", err)
	}
	if err := os.WriteFile(store.keyPath(), bytes.Repeat([]byte("a"), 16), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.KeyReadable(); err != nil {
		t.Fatalf("KeyReadable on 16-byte key failed: %v", err)
	}

	// EnsureKey under a regular file fails.
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureKey(filepath.Join(blocker, "sub")); err == nil {
		t.Fatalf("expected EnsureKey under file to fail")
	}
}

func TestIssueAndVerifyLifecycle(t *testing.T) {
	dir := t.TempDir()
	store := Store{Dir: dir}
	b := Binding{
		Argv:    []string{"rm", "-rf", "/tmp/work"},
		Cwd:     "/tmp",
		Targets: []string{"/tmp/work"},
		Level:   "danger",
		Extra:   "app.example.com",
	}

	// Missing key fails Issue and Verify with filesystem error (not ErrReject).
	if _, err := store.Issue(b, 0, ""); err == nil {
		t.Fatalf("expected Issue without key to fail")
	}
	if err := store.Verify("SS-ABCDEF", b); err == nil || errors.Is(err, ErrReject) {
		t.Fatalf("Verify without key = %v, want fs error", err)
	}

	if err := EnsureKey(dir); err != nil {
		t.Fatal(err)
	}

	// Missing, empty, and corrupt pending.json all return ErrReject.
	if err := store.Verify("SS-ABCDEF", b); !errors.Is(err, ErrReject) {
		t.Fatalf("Verify without pending.json = %v, want ErrReject", err)
	}
	if err := os.WriteFile(store.pendPath(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Verify("SS-ABCDEF", b); !errors.Is(err, ErrReject) {
		t.Fatalf("Verify with empty pending.json = %v, want ErrReject", err)
	}
	if err := os.WriteFile(store.pendPath(), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Verify("SS-ABCDEF", b); !errors.Is(err, ErrReject) {
		t.Fatalf("Verify with corrupt pending.json = %v, want ErrReject", err)
	}

	// Issue default prefix/ttl and custom prefix/ttl.
	code1, err := store.Issue(b, 0, "")
	if err != nil {
		t.Fatalf("Issue default failed: %v", err)
	}
	if !ValidFormat(code1, "") {
		t.Fatalf("default code %q has invalid format", code1)
	}
	code2, err := store.Issue(b, 5*time.Minute, "OK-")
	if err != nil {
		t.Fatalf("Issue custom failed: %v", err)
	}
	if !ValidFormat(code2, "OK-") {
		t.Fatalf("custom code %q has invalid format", code2)
	}

	// Unknown code is rejected.
	if err := store.Verify("SS-000000", b); !errors.Is(err, ErrReject) {
		t.Fatalf("Verify unknown code = %v, want ErrReject", err)
	}

	// Valid verify succeeds once and rejects replay.
	if err := store.Verify(code1, b); err != nil {
		t.Fatalf("Verify(code1) failed: %v", err)
	}
	if err := store.Verify(code1, b); !errors.Is(err, ErrReject) {
		t.Fatalf("replay Verify(code1) = %v, want ErrReject", err)
	}

	// Second pending code remains usable.
	if err := store.Verify(code2, b); err != nil {
		t.Fatalf("Verify(code2) failed: %v", err)
	}
}

func TestVerifyBindingMismatchPreservesCode(t *testing.T) {
	dir := t.TempDir()
	if err := EnsureKey(dir); err != nil {
		t.Fatal(err)
	}
	store := Store{Dir: dir}
	orig := Binding{
		Argv:    []string{"rm", "-rf", "/tmp/data"},
		Cwd:     "/tmp",
		Targets: []string{"/tmp/data"},
		Level:   "danger",
		Extra:   "host1.example.com",
	}
	code, err := store.Issue(orig, 5*time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}

	mismatches := []struct {
		name string
		b    Binding
	}{
		{"different argv", Binding{Argv: []string{"rm", "-rf", "/tmp/other"}, Cwd: orig.Cwd, Targets: orig.Targets, Level: orig.Level, Extra: orig.Extra}},
		{"different cwd", Binding{Argv: orig.Argv, Cwd: "/var/tmp", Targets: orig.Targets, Level: orig.Level, Extra: orig.Extra}},
		{"different targets", Binding{Argv: orig.Argv, Cwd: orig.Cwd, Targets: []string{"/tmp/other"}, Level: orig.Level, Extra: orig.Extra}},
		{"different level", Binding{Argv: orig.Argv, Cwd: orig.Cwd, Targets: orig.Targets, Level: "caution", Extra: orig.Extra}},
		{"different extra", Binding{Argv: orig.Argv, Cwd: orig.Cwd, Targets: orig.Targets, Level: orig.Level, Extra: "host2.example.com"}},
	}
	for _, tc := range mismatches {
		if err := store.Verify(code, tc.b); !errors.Is(err, ErrReject) {
			t.Errorf("%s: Verify = %v, want ErrReject", tc.name, err)
		}
	}

	// Original binding still verifies because mismatches keep the pending entry.
	if err := store.Verify(code, orig); err != nil {
		t.Fatalf("Verify with original binding after mismatches failed: %v", err)
	}
}

func TestVerifyExpiryAndPruning(t *testing.T) {
	dir := t.TempDir()
	if err := EnsureKey(dir); err != nil {
		t.Fatal(err)
	}
	store := Store{Dir: dir}
	b := Binding{Argv: []string{"rm", "-rf", "/tmp/a"}, Cwd: "/tmp", Level: "danger"}

	codeRecentExp, err := store.Issue(b, time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	codeOldExp, err := store.Issue(b, time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := store.load()
	if err != nil || len(rows) != 2 {
		t.Fatalf("load rows = %d err=%v", len(rows), err)
	}
	rows[0].Expiry = time.Now().Add(-10 * time.Second)
	rows[1].Expiry = time.Now().Add(-2 * time.Minute)
	if err := store.save(rows); err != nil {
		t.Fatal(err)
	}

	if err := store.Verify(codeRecentExp, b); !errors.Is(err, ErrReject) {
		t.Fatalf("Verify recently expired = %v, want ErrReject", err)
	}
	if err := store.Verify(codeOldExp, b); !errors.Is(err, ErrReject) {
		t.Fatalf("Verify pruned expired = %v, want ErrReject", err)
	}
}

func TestVerifySpentAndTamperedRows(t *testing.T) {
	dir := t.TempDir()
	if err := EnsureKey(dir); err != nil {
		t.Fatal(err)
	}
	store := Store{Dir: dir}
	b := Binding{Argv: []string{"git", "push", "--force"}, Cwd: "/tmp/repo", Level: "danger"}

	// Replay detection via spent file even if pending.json is restored.
	code, err := store.Issue(b, 5*time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	savedPend, err := os.ReadFile(store.pendPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Verify(code, b); err != nil {
		t.Fatalf("initial Verify failed: %v", err)
	}
	if err := os.WriteFile(store.pendPath(), savedPend, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Verify(code, b); !errors.Is(err, ErrReject) {
		t.Fatalf("Verify with spent nonce = %v, want ErrReject", err)
	}

	// Tampered MAC (valid hex and invalid hex) and invalid hex nonce.
	tamperCases := []struct {
		name   string
		mutate func(r *pending)
	}{
		{"wrong hex mac", func(r *pending) { r.Mac = strings.Repeat("00", 32) }},
		{"invalid hex mac", func(r *pending) { r.Mac = "not-hex!" }},
		{"invalid hex nonce", func(r *pending) { r.Nonce = "zzz!" }},
	}
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			if err := EnsureKey(d); err != nil {
				t.Fatal(err)
			}
			st := Store{Dir: d}
			c, err := st.Issue(b, 5*time.Minute, "")
			if err != nil {
				t.Fatal(err)
			}
			rows, err := st.load()
			if err != nil || len(rows) != 1 {
				t.Fatalf("load rows: %v", err)
			}
			tc.mutate(&rows[0])
			buf, err := json.Marshal(rows)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(st.pendPath(), buf, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := st.Verify(c, b); !errors.Is(err, ErrReject) {
				t.Fatalf("Verify(%s) = %v, want ErrReject", tc.name, err)
			}
		})
	}

	// appendSpent error when spent path is a directory.
	errDir := t.TempDir()
	if err := EnsureKey(errDir); err != nil {
		t.Fatal(err)
	}
	stErr := Store{Dir: errDir}
	c, err := stErr.Issue(b, 5*time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stErr.spentPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := stErr.Verify(c, b); err == nil || errors.Is(err, ErrReject) {
		t.Fatalf("Verify with unwritable spent dir = %v, want fs error", err)
	}
}

func TestIssueVerifyConcurrent(t *testing.T) {
	dir := t.TempDir()
	if err := EnsureKey(dir); err != nil {
		t.Fatal(err)
	}
	store := Store{Dir: dir}
	const n = 12
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		i := i
		go func() {
			defer wg.Done()
			b := Binding{
				Argv:  []string{"rm", "-rf", "/tmp/item-" + strconv.Itoa(i)},
				Cwd:   "/tmp",
				Level: "danger",
			}
			code, err := store.Issue(b, 5*time.Minute, "")
			if err != nil {
				t.Errorf("Issue %d failed: %v", i, err)
				return
			}
			if err := store.Verify(code, b); err != nil {
				t.Errorf("Verify %d failed: %v", i, err)
			}
		}()
	}
	wg.Wait()
}

func TestValidFormatAndEncode(t *testing.T) {
	cases := []struct {
		code   string
		prefix string
		want   bool
	}{
		{"SS-ABCD", "", true},
		{"SS-ABCDEF", "", true},
		{"SS-ABCD1234", "", true},
		{"SS-ABC", "", false},
		{"SS-ABCDEFGHI", "", false},
		{"SS-abcdef", "", false},
		{"SS-AB-CD", "", false},
		{"XX-ABCDEF", "", false},
		{"", "", false},
		{"AP-9Z8Y7X", "AP-", true},
		{"SS-9Z8Y7X", "AP-", false},
	}
	for _, tc := range cases {
		if got := ValidFormat(tc.code, tc.prefix); got != tc.want {
			t.Errorf("ValidFormat(%q, %q) = %v, want %v", tc.code, tc.prefix, got, tc.want)
		}
	}
	if got := encode([]byte{0, 1, 2}); len(got) != 3 {
		t.Fatalf("encode(3 bytes) = %q, want len 3", got)
	}
	if got := encode(bytes.Repeat([]byte{7}, 32)); len(got) != 6 {
		t.Fatalf("encode(32 bytes) = %q, want len 6", got)
	}
}

func TestCoverLifecycleAndValidation(t *testing.T) {
	if got := ResolveDir("/tmp/ignored", true); got != FixedDir() {
		t.Fatalf("ResolveDir(true) = %q, want FixedDir %q", got, FixedDir())
	}
	if got := ResolveDir("", false); got != FixedDir() {
		t.Fatalf("ResolveDir(false) = %q, want FixedDir %q", got, FixedDir())
	}

	dir := t.TempDir()
	id1, err := ArmCover(dir, 0)
	if err != nil {
		t.Fatalf("ArmCover default ttl failed: %v", err)
	}
	if len(id1) != 32 {
		t.Fatalf("cover id len = %d, want 32", len(id1))
	}
	if !CoverArmed(dir, id1) {
		t.Fatalf("CoverArmed(%q) = false, want true", id1)
	}

	// DisarmCover with traversal path must be ignored and keep key intact.
	DisarmCover(dir, "../key")
	if _, err := os.Stat(filepath.Join(dir, "key")); err != nil {
		t.Fatalf("DisarmCover traversal removed key: %v", err)
	}

	DisarmCover(dir, id1)
	if CoverArmed(dir, id1) {
		t.Fatalf("CoverArmed still true after DisarmCover")
	}

	// Invalid IDs and path traversal attempts.
	for _, badID := range []string{"", "..", "../key", "a/b", `a\b`, "x..y", "missing-id"} {
		if CoverArmed(dir, badID) {
			t.Errorf("CoverArmed(%q) = true, want false", badID)
		}
	}

	// Arm a cover and test tampering/expiry branches.
	id2, err := ArmCover(dir, 5*time.Minute)
	if err != nil {
		t.Fatalf("ArmCover explicit ttl failed: %v", err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	cPath, err := coverPath(dir, id2)
	if err != nil {
		t.Fatal(err)
	}

	// Expired cover with valid MAC.
	pastExp := strconv.FormatInt(time.Now().Add(-10*time.Second).Unix(), 10)
	expiredBody := id2 + "\n" + pastExp + "\n" + coverMAC(key, id2, pastExp) + "\n"
	if err := os.WriteFile(cPath, []byte(expiredBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if CoverArmed(dir, id2) {
		t.Fatalf("expired cover reported armed")
	}

	// Corrupt contents.
	futureExp := strconv.FormatInt(time.Now().Add(5*time.Minute).Unix(), 10)
	corruptBodies := []string{
		"only-two\nlines",
		"wrongid\n" + futureExp + "\n" + coverMAC(key, id2, futureExp) + "\n",
		id2 + "\nnot-a-number\n" + coverMAC(key, id2, "not-a-number") + "\n",
		id2 + "\n" + futureExp + "\nnot-hex!\n",
		id2 + "\n" + futureExp + "\n" + strings.Repeat("00", 32) + "\n",
	}
	for i, body := range corruptBodies {
		if err := os.WriteFile(cPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if CoverArmed(dir, id2) {
			t.Errorf("corrupt cover case %d reported armed", i)
		}
	}

	// Valid cover fails if key is too short or missing.
	validBody := id2 + "\n" + futureExp + "\n" + coverMAC(key, id2, futureExp) + "\n"
	if err := os.WriteFile(cPath, []byte(validBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if !CoverArmed(dir, id2) {
		t.Fatalf("restored valid cover not armed")
	}
	if err := os.WriteFile(filepath.Join(dir, "key"), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if CoverArmed(dir, id2) {
		t.Fatalf("cover reported armed with short key")
	}
	if err := os.Remove(filepath.Join(dir, "key")); err != nil {
		t.Fatal(err)
	}
	if CoverArmed(dir, id2) {
		t.Fatalf("cover reported armed with missing key")
	}

	// ArmCover error path when dir cannot be created.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ArmCover(filepath.Join(blocker, "state"), time.Minute); err == nil {
		t.Fatalf("expected ArmCover under regular file to fail")
	}
}

func TestDirFromAndStampSecurity(t *testing.T) {
	before := FixedDir()
	t.Setenv("HOME", t.TempDir())
	if after := FixedDir(); after != before {
		t.Fatalf("FixedDir changed with HOME env: %q -> %q", before, after)
	}

	dir := t.TempDir()
	exe := filepath.Join(dir, "spotter-sh")
	if err := os.WriteFile(exe, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state-a")
	uid := uint32(os.Getuid())
	const fallbackHome = "/home/user"
	wantFallback := filepath.Join(fallbackHome, ".local", "state", "spotter-sh")

	// Fallback cases with no stamp.
	if got := DirFrom("", 1000, fallbackHome); got != wantFallback {
		t.Errorf("DirFrom(empty exe) = %q, want %q", got, wantFallback)
	}
	if got := DirFrom(exe, 0, fallbackHome); got != systemStateDir {
		t.Errorf("DirFrom(root uid) = %q, want %q", got, systemStateDir)
	}
	if got := DirFrom("/usr/local/lib/spotter-sh/spotter-sh", 1000, fallbackHome); got != systemStateDir {
		t.Errorf("DirFrom(system exe path) = %q, want %q", got, systemStateDir)
	}
	if got := DirFrom(exe, 1000, ""); got != systemStateDir {
		t.Errorf("DirFrom(empty home) = %q, want %q", got, systemStateDir)
	}
	if got := DirFrom(exe, 1000, fallbackHome); got != wantFallback {
		t.Errorf("DirFrom(user fallback) = %q, want %q", got, wantFallback)
	}

	// WriteStamp rejects invalid paths.
	for _, bad := range []string{"", "relative/path", "/tmp/bad\x00dir"} {
		if err := WriteStamp(exe, bad); err == nil {
			t.Errorf("WriteStamp(%q) succeeded, want error", bad)
		}
	}

	// Symlinked exe resolves to real exe when writing stamp.
	link := filepath.Join(dir, "spotter-link")
	if err := os.Symlink(exe, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteStamp(link, state); err != nil {
		t.Fatalf("WriteStamp via symlink failed: %v", err)
	}
	if got := DirFrom(exe, uid, fallbackHome); got != state {
		t.Fatalf("DirFrom with valid stamp = %q, want %q", got, state)
	}

	// Updating writable stamp to a new path succeeds, and repeating is an idempotent no-op.
	stateB := filepath.Join(dir, "state-b")
	if err := WriteStamp(exe, stateB); err != nil {
		t.Fatalf("WriteStamp update failed: %v", err)
	}
	if err := WriteStamp(exe, stateB); err != nil {
		t.Fatalf("WriteStamp idempotent repeat failed: %v", err)
	}
	if got := DirFrom(exe, uid, fallbackHome); got != stateB {
		t.Fatalf("DirFrom after update = %q, want %q", got, stateB)
	}

	// Wrong exeUID rejects stamp.
	if got := DirFrom(exe, uid+1, fallbackHome); got != wantFallback {
		t.Errorf("DirFrom with mismatched uid = %q, want fallback %q", got, wantFallback)
	}

	// Group-writable and world-writable stamps are rejected.
	stamp := stampPath(exe)
	for _, perm := range []os.FileMode{0o664, 0o646} {
		if err := os.Chmod(stamp, perm); err != nil {
			t.Fatal(err)
		}
		if got := DirFrom(exe, uid, fallbackHome); got == stateB {
			t.Errorf("DirFrom accepted stamp with mode %o", perm)
		}
	}
	if err := os.Chmod(stamp, 0o644); err != nil {
		t.Fatal(err)
	}

	// Relative content inside stamp is rejected.
	if err := os.WriteFile(stamp, []byte("relative/state\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := DirFrom(exe, uid, fallbackHome); got == "relative/state" {
		t.Errorf("DirFrom accepted relative stamp")
	}

	// Symlink stamp is rejected.
	if err := os.Remove(stamp); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "real-stamp")
	if err := os.WriteFile(target, []byte(stateB+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, stamp); err != nil {
		t.Fatal(err)
	}
	if got := DirFrom(exe, uid, fallbackHome); got == stateB {
		t.Errorf("DirFrom accepted symlink stamp")
	}

	// passwdHome lookup for nonexistent uid returns empty.
	if got := passwdHome(-999999); got != "" {
		t.Errorf("passwdHome(-999999) = %q, want empty", got)
	}
}

func TestCallerControlsKeyAndRules(t *testing.T) {
	dir := t.TempDir()
	store := Store{Dir: dir}

	// Missing key fails closed (true).
	if !store.CallerControlsKey() {
		t.Fatalf("CallerControlsKey with missing key = false, want true")
	}
	if err := EnsureKey(dir); err != nil {
		t.Fatal(err)
	}
	// Key owned by current process is controlled by caller.
	if !store.CallerControlsKey() {
		t.Fatalf("CallerControlsKey with own key = false, want true")
	}

	cases := []struct {
		name     string
		uid      int
		gid      int
		mode     os.FileMode
		ruid     int
		rgid     int
		groups   []int
		groupsOK bool
		want     bool
	}{
		{"owner even mode 0000", 1000, 1000, 0o000, 1000, 1000, nil, true, true},
		{"other world readable", 0, 50, 0o604, 1000, 1000, []int{1000}, true, true},
		{"other group readable matching rgid", 0, 50, 0o640, 1000, 50, []int{1000}, true, true},
		{"other group readable matching supplementary group", 0, 50, 0o640, 1000, 1000, []int{100, 50}, true, true},
		{"other group readable groups unreadable fails closed", 0, 50, 0o640, 1000, 1000, nil, false, true},
		{"system install root:spotter-sh 0640 non-member", 0, 50, 0o640, 1000, 1000, []int{1000, 27}, true, false},
		{"root-owned 0600 even matching rgid", 0, 1000, 0o600, 1000, 1000, []int{1000}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := controlsKey(tc.uid, tc.gid, tc.mode, tc.ruid, tc.rgid, tc.groups, tc.groupsOK)
			if got != tc.want {
				t.Errorf("controlsKey = %v, want %v", got, tc.want)
			}
		})
	}
}
