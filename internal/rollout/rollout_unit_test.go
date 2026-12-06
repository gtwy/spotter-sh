// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package rollout

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gtwy/spotter-sh/internal/config"
)

func unsetEnv(t *testing.T, key string) {
	t.Helper()
	orig, had := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(key, orig)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func isolateRolloutEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"SPOTTER_SH_HOST", "SHELLSPOTTER_HOST",
		"SPOTTER_SH_MODE", "SHELLSPOTTER_MODE",
		"SPOTTER_SH_JUDGE_DELAY", "SHELLSPOTTER_JUDGE_DELAY",
	} {
		unsetEnv(t, k)
	}
}

func TestNormalizeCases(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"silent", "silent"},
		{"  SILENT \t", "silent"},
		{"enforce", "enforce"},
		{"EnForce", "enforce"},
		{"standard", "enforce"},
		{" STANDARD ", "enforce"},
		{"", ""},
		{"off", ""},
		{"permissive", ""},
	}
	for _, tc := range cases {
		if got := Normalize(tc.in); got != tc.want {
			t.Errorf("Normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCapture(t *testing.T) {
	t.Run("already sealed host keeps valid mode", func(t *testing.T) {
		isolateRolloutEnv(t)
		t.Setenv("SPOTTER_SH_HOST", "1")
		t.Setenv("SPOTTER_SH_MODE", "standard")
		if got := Capture("silent"); got != "enforce" {
			t.Fatalf("Capture = %q, want enforce", got)
		}
		if os.Getenv("SPOTTER_SH_MODE") != "standard" {
			t.Errorf("sealed MODE was rewritten to %q", os.Getenv("SPOTTER_SH_MODE"))
		}
	})

	t.Run("sealed host with empty mode falls back to config and seals", func(t *testing.T) {
		isolateRolloutEnv(t)
		t.Setenv("SPOTTER_SH_HOST", "1")
		if got := Capture("enforce"); got != "enforce" {
			t.Fatalf("Capture = %q, want enforce", got)
		}
		if os.Getenv("SPOTTER_SH_HOST") != "1" || os.Getenv("SPOTTER_SH_MODE") != "enforce" {
			t.Errorf("env host=%q mode=%q", os.Getenv("SPOTTER_SH_HOST"), os.Getenv("SPOTTER_SH_MODE"))
		}
	})

	t.Run("env mode overrides config mode", func(t *testing.T) {
		isolateRolloutEnv(t)
		t.Setenv("SPOTTER_SH_MODE", "enforce")
		if got := Capture("silent"); got != "enforce" {
			t.Fatalf("Capture = %q, want enforce", got)
		}
		if os.Getenv("SPOTTER_SH_HOST") != "1" || os.Getenv("SPOTTER_SH_MODE") != "enforce" {
			t.Errorf("env host=%q mode=%q", os.Getenv("SPOTTER_SH_HOST"), os.Getenv("SPOTTER_SH_MODE"))
		}
	})

	t.Run("legacy SHELLSPOTTER_MODE applies when SPOTTER_SH_MODE unset", func(t *testing.T) {
		isolateRolloutEnv(t)
		t.Setenv("SHELLSPOTTER_MODE", "standard")
		if got := Capture("silent"); got != "enforce" {
			t.Fatalf("Capture = %q, want enforce", got)
		}
		if os.Getenv("SPOTTER_SH_HOST") != "1" || os.Getenv("SPOTTER_SH_MODE") != "enforce" {
			t.Errorf("env host=%q mode=%q", os.Getenv("SPOTTER_SH_HOST"), os.Getenv("SPOTTER_SH_MODE"))
		}
	})

	t.Run("config mode used when env mode empty", func(t *testing.T) {
		isolateRolloutEnv(t)
		if got := Capture("standard"); got != "enforce" {
			t.Fatalf("Capture = %q, want enforce", got)
		}
	})

	t.Run("defaults to silent when both env and config empty or invalid", func(t *testing.T) {
		isolateRolloutEnv(t)
		if got := Capture("bogus"); got != "silent" {
			t.Fatalf("Capture(bogus) = %q, want silent", got)
		}
		if os.Getenv("SPOTTER_SH_HOST") != "1" || os.Getenv("SPOTTER_SH_MODE") != "silent" {
			t.Errorf("env host=%q mode=%q", os.Getenv("SPOTTER_SH_HOST"), os.Getenv("SPOTTER_SH_MODE"))
		}
	})
}

func TestSilentNowAndNoHostQueries(t *testing.T) {
	if Scan().Found {
		t.Skip("an ancestor is already a sealed host")
	}

	if got := HostMode(); got != "" {
		t.Errorf("HostMode() = %q, want empty", got)
	}
	if got := Var("MODE"); got != "" {
		t.Errorf("Var(MODE) = %q, want empty", got)
	}
	if got := JudgeDelay(); got != 0 {
		t.Errorf("JudgeDelay() = %v, want 0", got)
	}

	cases := []struct {
		name       string
		sysConfig  string
		envMode    string
		legacyMode string
		wantSilent bool
	}{
		{"own env enforce overrides silent config", "mode = \"silent\"\n", "enforce", "", false},
		{"own env standard overrides silent config", "mode = \"silent\"\n", "standard", "", false},
		{"own env silent overrides enforce config", "mode = \"enforce\"\n", "silent", "", true},
		{"legacy env enforce applies when current unset", "mode = \"silent\"\n", "", "enforce", false},
		{"invalid own env falls back to enforce config", "mode = \"enforce\"\n", "bogus", "", false},
		{"unset env uses silent config", "mode = \"silent\"\n", "", "", true},
		{"unset env with missing config stays silent", "", "", "", true},
		{"invalid config stays silent", "mode = [\n", "", "", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateRolloutEnv(t)
			dir := t.TempDir()
			sys := filepath.Join(dir, "system.toml")
			if tc.sysConfig != "" {
				if err := os.WriteFile(sys, []byte(tc.sysConfig), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			prev := loadLocations
			t.Cleanup(func() { loadLocations = prev })
			loadLocations = func(string) config.Locations {
				return config.Locations{System: sys, User: filepath.Join(dir, "user.toml"), Home: dir}
			}
			if tc.legacyMode != "" {
				t.Setenv("SHELLSPOTTER_MODE", tc.legacyMode)
			}
			if tc.envMode != "" {
				t.Setenv("SPOTTER_SH_MODE", tc.envMode)
			}
			if got := SilentNow(dir); got != tc.wantSilent {
				t.Fatalf("SilentNow = %v, want %v", got, tc.wantSilent)
			}
		})
	}
}

func TestReadEnvironAndPPID(t *testing.T) {
	if env := readEnviron(-1); env != nil {
		t.Errorf("readEnviron(-1) = %v, want nil", env)
	}
	if env := readEnviron(999999999); env != nil {
		t.Errorf("readEnviron(999999999) = %v, want nil", env)
	}
	if got := ppid(-1); got != 0 {
		t.Errorf("ppid(-1) = %d, want 0", got)
	}
	if got := ppid(999999999); got != 0 {
		t.Errorf("ppid(999999999) = %d, want 0", got)
	}

	if _, err := os.Stat("/proc/self/environ"); err != nil {
		t.Skip("/proc not available on this platform")
	}
	env := readEnviron(os.Getpid())
	if len(env) == 0 {
		t.Fatalf("readEnviron(self) returned empty map")
	}
	if got, want := ppid(os.Getpid()), os.Getppid(); got != want {
		t.Errorf("ppid(self) = %d, want %d", got, want)
	}
}

type rolloutProbeResult struct {
	Found      bool          `json:"found"`
	HostMode   string        `json:"host_mode"`
	CustomVar  string        `json:"custom_var"`
	JudgeDelay time.Duration `json:"judge_delay"`
	SilentNow  bool          `json:"silent_now"`
	ShimSilent bool          `json:"shim_silent"`
}

func TestRolloutSubprocessHelper(t *testing.T) {
	role := os.Getenv("SPOTTER_SH_ROLLOUT_HELPER")
	if role == "" {
		return
	}
	switch role {
	case "outer":
		// Outer sealed host starts middle process (which may also try to seal).
		cmd := exec.Command(os.Args[0], "-test.run=^TestRolloutSubprocessHelper$")
		env := filterEnv(os.Environ(),
			"SPOTTER_SH_ROLLOUT_HELPER",
			"SPOTTER_SH_HOST", "SHELLSPOTTER_HOST",
			"SPOTTER_SH_MODE", "SHELLSPOTTER_MODE",
			"SPOTTER_SH_JUDGE_DELAY", "SHELLSPOTTER_JUDGE_DELAY",
			"SPOTTER_SH_TEST_TAG",
		)
		env = append(env, "SPOTTER_SH_ROLLOUT_HELPER=inner")
		if mid := os.Getenv("SPOTTER_SH_MID_ENV"); mid != "" {
			for _, kv := range strings.Split(mid, "\n") {
				if kv != "" {
					env = append(env, kv)
				}
			}
		}
		cmd.Env = env
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("outer relay failed: %v", err)
		}
		_, _ = os.Stdout.Write(out)
	case "inner":
		cmd := exec.Command(os.Args[0], "-test.run=^TestRolloutSubprocessHelper$")
		env := filterEnv(os.Environ(),
			"SPOTTER_SH_ROLLOUT_HELPER",
			"SPOTTER_SH_MID_ENV",
			"SPOTTER_SH_HOST", "SHELLSPOTTER_HOST",
			"SPOTTER_SH_MODE", "SHELLSPOTTER_MODE",
			"SPOTTER_SH_JUDGE_DELAY", "SHELLSPOTTER_JUDGE_DELAY",
			"SPOTTER_SH_TEST_TAG",
		)
		env = append(env, "SPOTTER_SH_ROLLOUT_HELPER=leaf")
		if extra := os.Getenv("SPOTTER_SH_INNER_ENV"); extra != "" {
			for _, kv := range strings.Split(extra, "\n") {
				if kv != "" {
					env = append(env, kv)
				}
			}
		}
		cmd.Env = env
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("inner relay failed: %v", err)
		}
		_, _ = os.Stdout.Write(out)
	case "leaf":
		dir := t.TempDir()
		prev := loadLocations
		t.Cleanup(func() { loadLocations = prev })
		loadLocations = func(string) config.Locations {
			return config.Locations{System: filepath.Join(dir, "missing.toml"), Home: dir}
		}
		res := rolloutProbeResult{
			Found:      Scan().Found,
			HostMode:   HostMode(),
			CustomVar:  Var("TEST_TAG"),
			JudgeDelay: JudgeDelay(),
			SilentNow:  SilentNow(dir),
			ShimSilent: ShimSilent(dir),
		}
		b, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = os.Stdout.Write(append([]byte("ROLLOUT_JSON="), append(b, '\n')...))
	}
}

func filterEnv(env []string, drop ...string) []string {
	deny := map[string]bool{}
	for _, k := range drop {
		deny[k] = true
	}
	out := make([]string, 0, len(env))
	for _, e := range env {
		k, _, _ := strings.Cut(e, "=")
		if deny[k] {
			continue
		}
		out = append(out, e)
	}
	return out
}

func runRolloutChain(t *testing.T, outerEnv, midEnv, leafEnv []string) rolloutProbeResult {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestRolloutSubprocessHelper$")
	env := filterEnv(os.Environ(),
		"SPOTTER_SH_ROLLOUT_HELPER",
		"SPOTTER_SH_MID_ENV",
		"SPOTTER_SH_INNER_ENV",
		"SPOTTER_SH_HOST", "SHELLSPOTTER_HOST",
		"SPOTTER_SH_MODE", "SHELLSPOTTER_MODE",
		"SPOTTER_SH_JUDGE_DELAY", "SHELLSPOTTER_JUDGE_DELAY",
		"SPOTTER_SH_TEST_TAG",
	)
	env = append(env, "SPOTTER_SH_ROLLOUT_HELPER=outer")
	env = append(env, outerEnv...)
	if len(midEnv) > 0 {
		env = append(env, "SPOTTER_SH_MID_ENV="+strings.Join(midEnv, "\n"))
	}
	if len(leafEnv) > 0 {
		env = append(env, "SPOTTER_SH_INNER_ENV="+strings.Join(leafEnv, "\n"))
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("runRolloutChain failed: %v\noutput:\n%s", err, string(out))
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "ROLLOUT_JSON=") {
			var res rolloutProbeResult
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "ROLLOUT_JSON=")), &res); err != nil {
				t.Fatalf("unmarshal %q: %v", line, err)
			}
			return res
		}
	}
	t.Fatalf("missing ROLLOUT_JSON marker in output:\n%s", string(out))
	return rolloutProbeResult{}
}

func TestSealedHostAncestorSemantics(t *testing.T) {
	if _, err := os.Stat("/proc/self/environ"); err != nil {
		t.Skip("/proc not available on this platform")
	}
	if Scan().Found {
		t.Skip("an ancestor is already a sealed host")
	}

	// Ensure self binary is not already sealed in initial /proc/self/environ.
	if selfEnv := readEnviron(os.Getpid()); selfEnv["SPOTTER_SH_HOST"] == "1" || selfEnv["SHELLSPOTTER_HOST"] == "1" {
		t.Skip("test binary itself started with sealed host env")
	}

	cases := []struct {
		name           string
		outerEnv       []string
		midEnv         []string
		leafEnv        []string
		wantFound      bool
		wantMode       string
		wantTag        string
		wantDelay      time.Duration
		wantSilentNow  bool
		wantShimSilent bool
	}{
		{
			name:           "sealed enforce host with judge delay",
			outerEnv:       []string{"SPOTTER_SH_HOST=1", "SPOTTER_SH_MODE=enforce", "SPOTTER_SH_TEST_TAG=outer", "SPOTTER_SH_JUDGE_DELAY=250ms"},
			leafEnv:        []string{"SPOTTER_SH_MODE=silent"},
			wantFound:      true,
			wantMode:       "enforce",
			wantTag:        "outer",
			wantDelay:      250 * time.Millisecond,
			wantSilentNow:  false,
			wantShimSilent: false,
		},
		{
			name:           "outermost silent host wins over inner enforce host",
			outerEnv:       []string{"SPOTTER_SH_HOST=1", "SPOTTER_SH_MODE=silent", "SPOTTER_SH_TEST_TAG=outer", "SPOTTER_SH_JUDGE_DELAY=99s"},
			midEnv:         []string{"SPOTTER_SH_HOST=1", "SPOTTER_SH_MODE=enforce", "SPOTTER_SH_TEST_TAG=inner", "SPOTTER_SH_JUDGE_DELAY=10ms"},
			leafEnv:        []string{"SPOTTER_SH_MODE=enforce"},
			wantFound:      true,
			wantMode:       "silent",
			wantTag:        "outer",
			wantDelay:      5 * time.Second,
			wantSilentNow:  true,
			wantShimSilent: true,
		},
		{
			name:           "sealed host with invalid mode and bad delay stays silent",
			outerEnv:       []string{"SPOTTER_SH_HOST=1", "SPOTTER_SH_MODE=bogus", "SPOTTER_SH_JUDGE_DELAY=-5s"},
			leafEnv:        []string{"SPOTTER_SH_MODE=enforce"},
			wantFound:      true,
			wantMode:       "",
			wantDelay:      0,
			wantSilentNow:  true,
			wantShimSilent: true,
		},
		{
			name:           "legacy SHELLSPOTTER_HOST and standard mode",
			outerEnv:       []string{"SHELLSPOTTER_HOST=1", "SHELLSPOTTER_MODE=standard", "SPOTTER_SH_JUDGE_DELAY=not-a-dur"},
			leafEnv:        []string{"SPOTTER_SH_MODE=silent"},
			wantFound:      true,
			wantMode:       "enforce",
			wantDelay:      0,
			wantSilentNow:  false,
			wantShimSilent: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runRolloutChain(t, tc.outerEnv, tc.midEnv, tc.leafEnv)
			if got.Found != tc.wantFound || got.HostMode != tc.wantMode || got.CustomVar != tc.wantTag ||
				got.JudgeDelay != tc.wantDelay || got.SilentNow != tc.wantSilentNow || got.ShimSilent != tc.wantShimSilent {
				t.Errorf("got %+v, want found=%v mode=%q tag=%q delay=%v silentNow=%v shimSilent=%v",
					got, tc.wantFound, tc.wantMode, tc.wantTag, tc.wantDelay, tc.wantSilentNow, tc.wantShimSilent)
			}
		})
	}
}
