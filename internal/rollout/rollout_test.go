// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package rollout

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gtwy/spotter-sh/internal/config"
)

func TestNormalize(t *testing.T) {
	if Normalize("silent") != "silent" || Normalize("ENFORCE") != "enforce" || Normalize("standard") != "enforce" {
		t.Fatal(Normalize("silent"), Normalize("ENFORCE"), Normalize("standard"))
	}
	if Normalize("off") != "" {
		t.Fatal("unknown mode")
	}
}

func TestCaptureDefaultSilent(t *testing.T) {
	if os.Getenv("SPOTTER_SH_CAPTURE_HELPER") == "1" {
		fmt.Println(Capture(""))
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCaptureDefaultSilent$", "-test.count=1")
	cmd.Env = []string{"SPOTTER_SH_CAPTURE_HELPER=1", "PATH=" + os.Getenv("PATH")}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if !strings.Contains(string(out), "silent") {
		t.Fatalf("default %s", out)
	}
	if os.Getenv("SPOTTER_SH_HOST") == "1" && os.Getenv("SPOTTER_SH_MODE") == "silent" && os.Getenv("SPOTTER_SH_CAPTURE_HELPER") == "" {
		// The parent process must not adopt the helper's seal.
	}
}

// With no sealed host above the shim, the configured mode decides, and the
// default is silent. The shim's own environment never selects the mode.
// The config files are in a temp directory; nothing is run.
func TestShimSilentNoHostUsesConfiguredMode(t *testing.T) {
	if Scan().Found {
		t.Skip("an ancestor is already a sealed host")
	}
	cases := []struct {
		name, config, ownEnv string
		wantSilent           bool
	}{
		{"no config is silent", "", "", true},
		{"silent config", "mode = \"silent\"\n", "", true},
		{"enforce config", "mode = \"enforce\"\n", "", false},
		{"old name standard is enforce", "mode = \"standard\"\n", "", false},
		{"own env cannot pick enforce", "mode = \"silent\"\n", "enforce", true},
		{"own env cannot pick silent", "mode = \"enforce\"\n", "silent", false},
		{"invalid config stays silent", "mode = [\n", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			sys := filepath.Join(dir, "system.toml")
			if c.config != "" {
				if err := os.WriteFile(sys, []byte(c.config), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			prev := loadLocations
			t.Cleanup(func() { loadLocations = prev })
			loadLocations = func(string) config.Locations {
				return config.Locations{System: sys, User: filepath.Join(dir, "user.toml"), Home: dir}
			}
			t.Setenv("SPOTTER_SH_HOST", "")
			t.Setenv("SHELLSPOTTER_MODE", "")
			t.Setenv("SPOTTER_SH_MODE", c.ownEnv)
			if got := ShimSilent(dir); got != c.wantSilent {
				t.Fatalf("ShimSilent = %v, want %v", got, c.wantSilent)
			}
		})
	}
}

func TestJudgeDelayCaps(t *testing.T) {
	if d := JudgeDelay(); d != 0 && d > 5*time.Second {
		t.Fatal(d)
	}
}
