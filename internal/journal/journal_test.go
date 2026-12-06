// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package journal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gtwy/spotter-sh"
)

func TestLoggerWriteFiltering(t *testing.T) {
	cases := []struct {
		name      string
		level     string
		emptyPath bool
		ev        Event
		near      bool
		wantWrite bool
	}{
		{
			name:      "off skips catch",
			level:     "off",
			ev:        Event{Event: "catch", Cmd: "rm"},
			wantWrite: false,
		},
		{
			name:      "empty path skips catch",
			level:     "all",
			emptyPath: true,
			ev:        Event{Event: "catch", Cmd: "rm"},
			wantWrite: false,
		},
		{
			name:      "catch skips plain allow",
			level:     "catch",
			ev:        Event{Event: "allow", Cmd: "rm"},
			near:      false,
			wantWrite: false,
		},
		{
			name:      "catch writes near allow",
			level:     "catch",
			ev:        Event{Event: "allow", Cmd: "rm"},
			near:      true,
			wantWrite: true,
		},
		{
			name:      "catch writes catch event",
			level:     "catch",
			ev:        Event{Event: "catch", Cmd: "rm"},
			near:      false,
			wantWrite: true,
		},
		{
			name:      "all writes plain allow",
			level:     "all",
			ev:        Event{Event: "allow", Cmd: "ls"},
			near:      false,
			wantWrite: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := ""
			if !tc.emptyPath {
				path = filepath.Join(t.TempDir(), "nested", "spotter.log")
			}
			lg := Logger{Path: path, Level: tc.level}
			if err := lg.Write(tc.ev, tc.near); err != nil {
				t.Fatalf("Write returned error: %v", err)
			}
			if tc.emptyPath {
				return
			}
			data, err := os.ReadFile(path)
			if !tc.wantWrite {
				if !os.IsNotExist(err) {
					t.Fatalf("expected no log file, got err=%v data=%q", err, string(data))
				}
				return
			}
			if err != nil {
				t.Fatalf("expected log file written, got err=%v", err)
			}
			var got Event
			if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &got); err != nil {
				t.Fatalf("invalid json line %q: %v", string(data), err)
			}
			if got.Event != tc.ev.Event || got.Cmd != tc.ev.Cmd {
				t.Fatalf("got event=%q cmd=%q, want %q %q", got.Event, got.Cmd, tc.ev.Event, tc.ev.Cmd)
			}
			if got.Ts == "" {
				t.Fatalf("expected Ts to be auto-populated")
			}
			if _, err := time.Parse(time.RFC3339, got.Ts); err != nil {
				t.Fatalf("auto-populated Ts %q is not RFC3339: %v", got.Ts, err)
			}
			if got.V != spottersh.Version {
				t.Fatalf("got V=%q, want %q", got.V, spottersh.Version)
			}
		})
	}
}

func TestLoggerWritePreservesExplicitFieldsAndRedacts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spotter.log")
	lg := Logger{Path: path, Level: "all"}
	explicitTs := "2026-01-15T12:00:00Z"
	ev := Event{
		Ts:        explicitTs,
		V:         "9.9.9-test",
		Event:     "catch",
		Cmd:       "mysql --password synthsecretvalue",
		Argv:      []string{"mysql", "-p", "synthsecretvalue", "SS-ABCD12"},
		Case:      "API_KEY=synthapikey99",
		Reason:    "postgres://user:synthdbpass@db.example.com/app with SS-WXYZ34",
		Decision:  "allow --token synthtokenval",
		DecidedBy: "bearer synthbearertoken1234",
		Top:       []string{"--secret", "synthtopsecret"},
	}
	if err := lg.Write(ev, false); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	buf, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	raw := string(buf)
	for _, secret := range []string{"synthsecretvalue", "synthapikey99", "synthdbpass", "synthtokenval", "synthbearertoken1234", "synthtopsecret"} {
		if strings.Contains(raw, secret) {
			t.Errorf("log leaked secret %q in %s", secret, raw)
		}
	}
	for _, code := range []string{"SS-ABCD12", "SS-WXYZ34"} {
		if !strings.Contains(raw, code) {
			t.Errorf("log stripped approval code %q in %s", code, raw)
		}
	}
	var got Event
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &got); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if got.Ts != explicitTs {
		t.Errorf("Ts = %q, want %q", got.Ts, explicitTs)
	}
	if got.V != "9.9.9-test" {
		t.Errorf("V = %q, want %q", got.V, "9.9.9-test")
	}
}

func TestLoggerRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "spotter.log")

	// Below threshold: should not rotate.
	small := []byte(`{"ts":"2026-01-15T10:00:00Z","event":"catch","cmd":"rm","v":"1"}` + "\n")
	if err := os.WriteFile(path, small, 0o600); err != nil {
		t.Fatal(err)
	}
	lg := Logger{Path: path, Level: "all", MaxMB: 1}
	if err := lg.Write(Event{Event: "catch", Cmd: "git"}, false); err != nil {
		t.Fatalf("Write below threshold: %v", err)
	}
	if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
		t.Fatalf("rotated prematurely when below MaxMB: err=%v", err)
	}

	// At/above 1 MiB threshold: should rotate to .1 and start a fresh active file.
	big := make([]byte, (1<<20)+16)
	for i := range big {
		big[i] = 'x'
	}
	if err := os.WriteFile(path, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := lg.Write(Event{Event: "hardblock", Cmd: "dd"}, false); err != nil {
		t.Fatalf("Write triggering rotation: %v", err)
	}
	rotStat, err := os.Stat(path + ".1")
	if err != nil {
		t.Fatalf("expected rotated file %s.1: %v", path, err)
	}
	if rotStat.Size() != int64(len(big)) {
		t.Errorf("rotated size = %d, want %d", rotStat.Size(), len(big))
	}
	active, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read active log: %v", err)
	}
	if !strings.Contains(string(active), `"hardblock"`) || len(active) >= 1<<20 {
		t.Fatalf("unexpected active log after rotation: len=%d content=%q", len(active), string(active))
	}

	// MaxMB <= 0 disables rotation even when large.
	if err := os.Remove(path + ".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, big, 0o600); err != nil {
		t.Fatal(err)
	}
	noRot := Logger{Path: path, Level: "all", MaxMB: 0}
	if err := noRot.Write(Event{Event: "catch", Cmd: "mv"}, false); err != nil {
		t.Fatalf("Write with MaxMB=0: %v", err)
	}
	if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
		t.Fatalf("expected no rotation with MaxMB=0, got err=%v", err)
	}
}

func TestLoggerWriteErrors(t *testing.T) {
	dir := t.TempDir()

	// Parent path is a regular file so MkdirAll fails.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	lg := Logger{Path: filepath.Join(blocker, "spotter.log"), Level: "all"}
	if err := lg.Write(Event{Event: "catch"}, false); err == nil {
		t.Fatalf("expected error when parent directory is a file")
	}

	// Log path itself is a directory so OpenFile fails.
	subDir := filepath.Join(dir, "asdir")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lgDir := Logger{Path: subDir, Level: "all"}
	if err := lgDir.Write(Event{Event: "catch"}, false); err == nil {
		t.Fatalf("expected error when log path is a directory")
	}
}

func TestLoggerConcurrentWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "concurrent.log")
	lg := Logger{Path: path, Level: "all"}
	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			if err := lg.Write(Event{Event: "catch", Cmd: "rm"}, false); err != nil {
				t.Errorf("concurrent Write failed: %v", err)
			}
		}()
	}
	wg.Wait()

	counts, err := Summary(path, time.Time{})
	if err != nil {
		t.Fatalf("Summary failed: %v", err)
	}
	if counts["catch"] != workers || counts["cmd:rm"] != workers {
		t.Fatalf("counts = %v, want catch=%d cmd:rm=%d", counts, workers, workers)
	}
}

func TestSummary(t *testing.T) {
	dir := t.TempDir()

	// Missing file returns empty map and nil error.
	missing, err := Summary(filepath.Join(dir, "does-not-exist.log"), time.Time{})
	if err != nil {
		t.Fatalf("Summary on missing file returned error: %v", err)
	}
	if missing == nil || len(missing) != 0 {
		t.Fatalf("Summary on missing file = %#v, want empty map", missing)
	}

	// Directory path returns an error.
	if _, err := Summary(dir, time.Time{}); err == nil {
		t.Fatalf("expected error when Summary reads a directory")
	}

	// Mix of valid events, blank lines, corrupt JSON, unparseable timestamp, empty timestamp, and no trailing newline.
	logPath := filepath.Join(dir, "spotter.log")
	lines := strings.Join([]string{
		`{"ts":"2026-01-01T00:00:00Z","event":"catch","cmd":"rm","v":"1"}`,
		``,
		`not valid json`,
		`{"ts":"2026-02-01T12:00:00Z","event":"hardblock","cmd":"dd","v":"1"}`,
		`{"ts":"2026-02-02T12:00:00Z","event":"catch","v":"1"}`,
		`{"ts":"not-a-timestamp","event":"allow_near","cmd":"mv","v":"1"}`,
		`{"event":"catch","cmd":"rm","v":"1"}`,
	}, "\n") // intentionally no trailing newline
	if err := os.WriteFile(logPath, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	allCounts, err := Summary(logPath, time.Time{})
	if err != nil {
		t.Fatalf("Summary(zero since) failed: %v", err)
	}
	wantAll := map[string]int{
		"catch":      3,
		"hardblock":  1,
		"allow_near": 1,
		"cmd:rm":     2,
		"cmd:dd":     1,
		"cmd:mv":     1,
	}
	if !reflect.DeepEqual(allCounts, wantAll) {
		t.Fatalf("Summary(zero since) = %v, want %v", allCounts, wantAll)
	}

	cutoff := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	recentCounts, err := Summary(logPath, cutoff)
	if err != nil {
		t.Fatalf("Summary(with since) failed: %v", err)
	}
	wantRecent := map[string]int{
		"catch":      2, // 2026-02-02 + empty ts
		"hardblock":  1,
		"allow_near": 1, // unparseable ts is kept
		"cmd:rm":     1, // from empty-ts entry
		"cmd:dd":     1,
		"cmd:mv":     1,
	}
	if !reflect.DeepEqual(recentCounts, wantRecent) {
		t.Fatalf("Summary(with since) = %v, want %v", recentCounts, wantRecent)
	}
}

func TestSplitLines(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"a", []string{"a"}},
		{"a\n", []string{"a"}},
		{"a\nb", []string{"a", "b"}},
		{"a\n\nb\n", []string{"a", "", "b"}},
	}
	for _, tc := range cases {
		if got := splitLines(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("splitLines(%q) = %#v, want %#v", tc.in, got, tc.want)
		}
	}
}
