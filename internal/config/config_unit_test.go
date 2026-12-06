// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDefaultsValues(t *testing.T) {
	cfg := Defaults()
	if cfg.Mode != "silent" {
		t.Errorf("Mode = %q, want silent", cfg.Mode)
	}
	if cfg.Fail != "closed" {
		t.Errorf("Fail = %q, want closed", cfg.Fail)
	}
	if cfg.FailTimeout != 2*time.Second || cfg.ProbeTimeout != 1500*time.Millisecond || cfg.WalkTimeout != 1500*time.Millisecond {
		t.Errorf("unexpected default timeouts: fail=%v probe=%v walk=%v", cfg.FailTimeout, cfg.ProbeTimeout, cfg.WalkTimeout)
	}
	if cfg.Thresholds.BulkTargets != 100 || cfg.Thresholds.TreeFiles != 2000 || cfg.Thresholds.TreeBytes != 1<<30 ||
		cfg.Thresholds.RecursivePermFiles != 500 || cfg.Thresholds.OverwriteFiles != 100 {
		t.Errorf("unexpected default thresholds: %+v", cfg.Thresholds)
	}
	if cfg.Approval.Mode != "auto" || cfg.Approval.CodeTTL != 120*time.Second || cfg.Approval.CodePrefix != "SS-" || cfg.Approval.DecisionTimeout != 300*time.Second {
		t.Errorf("unexpected default approval: %+v", cfg.Approval)
	}
	if !cfg.ForceRate.Enabled || cfg.ForceRate.Max != 5 || cfg.ForceRate.Window != 10*time.Minute {
		t.Errorf("unexpected default force_rate: %+v", cfg.ForceRate)
	}
	if cfg.Paths.MarkerFile != ".spotter-sh-protect" {
		t.Errorf("MarkerFile = %q", cfg.Paths.MarkerFile)
	}
	if len(cfg.Commands.Packs) != 5 || len(cfg.Commands.BuildOutput) != 8 {
		t.Errorf("unexpected commands defaults: %+v", cfg.Commands)
	}
	if !cfg.DB.InjectSafe || !cfg.DB.DryRunCounts || cfg.DB.SQLScanKB != 256 {
		t.Errorf("unexpected db defaults: %+v", cfg.DB)
	}
	if cfg.Log.Level != "catch" || cfg.Log.MaxMB != 50 || cfg.Log.SilentMaxMB != 32 || cfg.Log.SilentMaxAge != 14*24*time.Hour {
		t.Errorf("unexpected log defaults: %+v", cfg.Log)
	}
	if cfg.Sources == nil || cfg.Honored == nil {
		t.Errorf("Sources/Honored maps must be initialized")
	}
}

func TestDefaultLocationsAndFindProjectFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	root := t.TempDir()
	projFile := filepath.Join(root, ".spotter-sh.toml")
	if err := os.WriteFile(projFile, []byte("mode = \"silent\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(root, "a", "b", "c")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	// A directory named .spotter-sh.toml in a child dir must be ignored.
	if err := os.MkdirAll(filepath.Join(root, "a", ".spotter-sh.toml"), 0o755); err != nil {
		t.Fatal(err)
	}

	if got := FindProjectFile(nested); got != projFile {
		t.Fatalf("FindProjectFile(%q) = %q, want %q", nested, got, projFile)
	}

	loc := DefaultLocations(nested)
	if loc.System != "/etc/spotter-sh/config.toml" {
		t.Errorf("System = %q", loc.System)
	}
	wantUser := filepath.Join(home, ".config", "spotter-sh", "config.toml")
	if loc.User != wantUser {
		t.Errorf("User = %q, want %q", loc.User, wantUser)
	}
	if loc.Project != projFile {
		t.Errorf("Project = %q, want %q", loc.Project, projFile)
	}
	if loc.Home != home {
		t.Errorf("Home = %q, want %q", loc.Home, home)
	}

	// Empty cwd uses os.Getwd().
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(nested); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })
	gotCwd := FindProjectFile("")
	// Resolve symlinks in case temp dir sits under a symlinked mount.
	wantEval, _ := filepath.EvalSymlinks(projFile)
	gotEval, _ := filepath.EvalSymlinks(gotCwd)
	if gotCwd != projFile && (wantEval == "" || gotEval != wantEval) {
		t.Errorf("FindProjectFile(\"\") = %q, want %q", gotCwd, projFile)
	}

	// Unmarked temp tree returns empty string (unless an ancestor on the test host has one).
	emptyTree := t.TempDir()
	if got := FindProjectFile(emptyTree); got != "" {
		// Verify any returned path actually exists as a file outside emptyTree.
		if strings.HasPrefix(got, emptyTree) {
			t.Errorf("FindProjectFile(%q) unexpectedly found %q inside empty tree", emptyTree, got)
		}
	}
}

func TestLoadSystemAllKeysAndHomeExpansion(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home-user")
	sys := filepath.Join(dir, "system.toml")
	content := strings.Join([]string{
		`# Full system config`,
		`mode = "enforce"`,
		`fail = "open"`,
		`fail_timeout_ms = 3500`,
		`probe_timeout_ms = 1200`,
		`walk_timeout_ms = 900`,
		`hook_command = "/usr/local/bin/spotter-hook"`,
		``,
		`[thresholds]`,
		`bulk_targets = 42`,
		`tree_files = 750`,
		`tree_bytes = "2GB"`,
		`recursive_perm_files = 120`,
		`overwrite_files = 33`,
		``,
		`[approval]`,
		`mode = "hook"`,
		`code_ttl_sec = 90`,
		`code_prefix = "OK-"`,
		`decision_timeout_sec = 180`,
		``,
		`[force_rate]`,
		`enabled = false`,
		`max = 9`,
		`window_min = 15`,
		``,
		`[paths]`,
		`protect_extra = ["/opt/vault/**", "/var/backups"]`,
		`allow_extra = ["/opt/vault/tmp/**"]`,
		`marker_file = ".keep-safe"`,
		``,
		`[commands]`,
		`disable = ["shred"]`,
		`packs = ["files", "git"]`,
		`[commands.build_output]`,
		`names = ["dist", "out"]`,
		``,
		`[db]`,
		`inject_safe_mode_interactive = false`,
		`dry_run_counts = false`,
		`sql_scan_kb = 128`,
		``,
		`[limits]`,
		`enabled = true`,
		`tasks_max = 64`,
		`memory_max = "512M"`,
		``,
		`[redact]`,
		`extra_patterns = ["tok_[a-z]+"]`,
		``,
		`[log]`,
		`path = "~/logs/spotter.log"`,
		`level = "all"`,
		`log_max_mb = 25`,
		`redact_home = true`,
		`silent_path = "~/logs/silent.jsonl"`,
		`silent_max_mb = 16`,
		`silent_max_age_hours = 48`,
	}, "\n") + "\n"
	if err := os.WriteFile(sys, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(Locations{System: sys, Home: home})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Mode != "enforce" || cfg.Fail != "open" {
		t.Errorf("mode/fail = %q/%q", cfg.Mode, cfg.Fail)
	}
	if cfg.FailTimeout != 3500*time.Millisecond || cfg.ProbeTimeout != 1200*time.Millisecond || cfg.WalkTimeout != 900*time.Millisecond {
		t.Errorf("timeouts = %v/%v/%v", cfg.FailTimeout, cfg.ProbeTimeout, cfg.WalkTimeout)
	}
	if cfg.HookCommand != "/usr/local/bin/spotter-hook" {
		t.Errorf("HookCommand = %q", cfg.HookCommand)
	}
	if cfg.Thresholds != (Thresholds{BulkTargets: 42, TreeFiles: 750, TreeBytes: 2 << 30, RecursivePermFiles: 120, OverwriteFiles: 33}) {
		t.Errorf("Thresholds = %+v", cfg.Thresholds)
	}
	if cfg.Approval != (Approval{Mode: "hook", CodeTTL: 90 * time.Second, CodePrefix: "OK-", DecisionTimeout: 180 * time.Second}) {
		t.Errorf("Approval = %+v", cfg.Approval)
	}
	if cfg.ForceRate != (ForceRate{Enabled: false, Max: 9, Window: 15 * time.Minute}) {
		t.Errorf("ForceRate = %+v", cfg.ForceRate)
	}
	if !reflect.DeepEqual(cfg.Paths.ProtectExtra, []string{"/opt/vault/**", "/var/backups"}) ||
		!reflect.DeepEqual(cfg.Paths.AllowExtra, []string{"/opt/vault/tmp/**"}) ||
		cfg.Paths.MarkerFile != ".keep-safe" {
		t.Errorf("Paths = %+v", cfg.Paths)
	}
	if !reflect.DeepEqual(cfg.Commands.Disable, []string{"shred"}) ||
		!reflect.DeepEqual(cfg.Commands.Packs, []string{"files", "git"}) ||
		!reflect.DeepEqual(cfg.Commands.BuildOutput, []string{"dist", "out"}) {
		t.Errorf("Commands = %+v", cfg.Commands)
	}
	if cfg.DB != (DB{InjectSafe: false, DryRunCounts: false, SQLScanKB: 128}) {
		t.Errorf("DB = %+v", cfg.DB)
	}
	if cfg.Limits != (Limits{Enabled: true, TasksMax: 64, MemoryMax: "512M"}) {
		t.Errorf("Limits = %+v", cfg.Limits)
	}
	if !reflect.DeepEqual(cfg.RedactExtra, []string{"tok_[a-z]+"}) {
		t.Errorf("RedactExtra = %v", cfg.RedactExtra)
	}
	wantLog := filepath.Join(home, "logs", "spotter.log")
	wantSilent := filepath.Join(home, "logs", "silent.jsonl")
	if cfg.Log.Path != wantLog || cfg.Log.SilentPath != wantSilent || cfg.Log.Level != "all" ||
		cfg.Log.MaxMB != 25 || !cfg.Log.RedactHome || cfg.Log.SilentMaxMB != 16 || cfg.Log.SilentMaxAge != 48*time.Hour {
		t.Errorf("Log = %+v", cfg.Log)
	}
	for _, k := range []string{"mode", "fail", "thresholds", "approval", "paths", "commands", "db", "limits", "log", "hook_command", "force_rate", "redact"} {
		if cfg.Sources[k] != sys || !cfg.Honored[k] {
			t.Errorf("key %q source=%q honored=%v, want %q/true", k, cfg.Sources[k], cfg.Honored[k], sys)
		}
	}

	// Non-positive silent_max_mb and silent_max_age_hours keep defaults.
	sysZero := filepath.Join(dir, "zero.toml")
	if err := os.WriteFile(sysZero, []byte("[log]\nsilent_max_mb = 0\nsilent_max_age_hours = -5\npath = \"/var/log/spotter.log\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgZero, err := Load(Locations{System: sysZero, Home: ""})
	if err != nil {
		t.Fatalf("Load zero: %v", err)
	}
	if cfgZero.Log.SilentMaxMB != 32 || cfgZero.Log.SilentMaxAge != 14*24*time.Hour {
		t.Errorf("zero/negative silent log limits overrode defaults: %+v", cfgZero.Log)
	}
	if cfgZero.Log.Path != "/var/log/spotter.log" {
		t.Errorf("absolute log path changed: %q", cfgZero.Log.Path)
	}
	if !strings.HasPrefix(cfgZero.Log.SilentPath, "~/") {
		t.Errorf("empty Home should leave ~/ unexpanded, got %q", cfgZero.Log.SilentPath)
	}
}

func TestLoadLowerLayersAndErrors(t *testing.T) {
	dir := t.TempDir()
	sys := filepath.Join(dir, "system.toml")
	user := filepath.Join(dir, "user.toml")
	proj := filepath.Join(dir, "project.toml")

	if err := os.WriteFile(sys, []byte(`
mode = "enforce"
fail = "closed"
[thresholds]
bulk_targets = 50
tree_files = 500
tree_bytes = "500MB"
recursive_perm_files = 200
overwrite_files = 40
[paths]
protect_extra = ["/opt/a"]
`), 0o644); err != nil {
		t.Fatal(err)
	}

	// User layer attempts to loosen thresholds and override disallowed keys.
	if err := os.WriteFile(user, []byte(`
mode = "silent"
fail = "open"
hook_command = "/opt/fake-hook"
[thresholds]
bulk_targets = 500
tree_files = 5000
tree_bytes = "2GB"
recursive_perm_files = 1000
overwrite_files = 200
[paths]
protect_extra = ["/opt/b"]
allow_extra = ["/opt/a"]
[commands]
disable = ["rm"]
packs = []
[commands.build_output]
names = ["everything"]
[approval]
mode = "code"
[force_rate]
enabled = false
[log]
level = "none"
silent_path = "/var/tmp/other.jsonl"
silent_max_mb = 1
silent_max_age_hours = 1
`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Project layer tightens thresholds and adds one more protected path.
	if err := os.WriteFile(proj, []byte(`
[thresholds]
bulk_targets = 20
tree_files = 100
tree_bytes = "100MB"
recursive_perm_files = 50
overwrite_files = 10
[paths]
protect_extra = ["/opt/c"]
`), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(Locations{
		System:  sys,
		User:    user,
		Project: proj,
		Home:    dir,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Mode != "enforce" || cfg.Fail != "closed" || cfg.HookCommand != "" {
		t.Errorf("lower layer changed restricted keys: mode=%q fail=%q hook=%q", cfg.Mode, cfg.Fail, cfg.HookCommand)
	}
	if cfg.Thresholds != (Thresholds{BulkTargets: 20, TreeFiles: 100, TreeBytes: 100 << 20, RecursivePermFiles: 50, OverwriteFiles: 10}) {
		t.Errorf("Thresholds = %+v", cfg.Thresholds)
	}
	if !reflect.DeepEqual(cfg.Paths.ProtectExtra, []string{"/opt/a", "/opt/b", "/opt/c"}) {
		t.Errorf("ProtectExtra = %v", cfg.Paths.ProtectExtra)
	}
	if len(cfg.Paths.AllowExtra) != 0 || len(cfg.Commands.Disable) != 0 {
		t.Errorf("lower layer weakened allow_extra/disable: %+v %+v", cfg.Paths.AllowExtra, cfg.Commands.Disable)
	}
	if cfg.Sources["thresholds"] != proj || !cfg.Honored["thresholds"] {
		t.Errorf("thresholds source=%q honored=%v", cfg.Sources["thresholds"], cfg.Honored["thresholds"])
	}
	if cfg.Sources["paths.protect_extra"] != proj || !cfg.Honored["paths.protect_extra"] {
		t.Errorf("protect_extra source=%q honored=%v", cfg.Sources["paths.protect_extra"], cfg.Honored["paths.protect_extra"])
	}
	for _, k := range []string{
		"fail", "mode", "commands.disable", "commands.packs", "commands.build_output.names",
		"approval.mode", "force_rate.enabled", "paths.allow_extra",
		"log.level", "log.silent_path", "log.silent_max_mb", "log.silent_max_age_hours", "hook_command",
	} {
		if cfg.Sources[k] != user || cfg.Honored[k] {
			t.Errorf("disallowed key %q: source=%q honored=%v, want %q/false", k, cfg.Sources[k], cfg.Honored[k], user)
		}
	}

	// Missing files are not an error.
	missingCfg, err := Load(Locations{
		System:  filepath.Join(dir, "no-sys.toml"),
		User:    filepath.Join(dir, "no-user.toml"),
		Project: filepath.Join(dir, "no-proj.toml"),
		Home:    dir,
	})
	if err != nil {
		t.Fatalf("Load missing files: %v", err)
	}
	if missingCfg.Mode != "silent" {
		t.Errorf("missing config mode = %q, want silent", missingCfg.Mode)
	}

	// Invalid fail value in system config fails closed.
	badFail := filepath.Join(dir, "bad-fail.toml")
	if err := os.WriteFile(badFail, []byte("fail = \"maybe\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(Locations{System: badFail}); err == nil || !strings.Contains(err.Error(), "fail must be closed or open") {
		t.Errorf("bad fail err = %v, want fail must be closed or open", err)
	}

	// Invalid TOML in system or lower layer fails closed.
	badToml := filepath.Join(dir, "bad.toml")
	if err := os.WriteFile(badToml, []byte("not_an_assignment\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(Locations{System: badToml}); err == nil {
		t.Errorf("expected error for invalid system TOML")
	}
	if _, err := Load(Locations{User: badToml}); err == nil {
		t.Errorf("expected error for invalid user TOML")
	}

	// Directory path as config file triggers read error (not IsNotExist).
	if _, err := Load(Locations{System: dir}); err == nil {
		t.Errorf("expected error when System path is a directory")
	}
	if _, err := Load(Locations{User: dir}); err == nil {
		t.Errorf("expected error when User path is a directory")
	}
}

func TestParseBytes(t *testing.T) {
	cases := []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{"0", 0, false},
		{"512", 512, false},
		{"2KB", 2 << 10, false},
		{"3k", 3 << 10, false},
		{"4MB", 4 << 20, false},
		{"5m", 5 << 20, false},
		{"1GB", 1 << 30, false},
		{"2g", 2 << 30, false},
		{` "6 MB" `, 6 << 20, false},
		{" 6 MB ", 6 << 20, false},
		{"", 0, true},
		{`""`, 0, true},
		{"abcMB", 0, true},
		{"12TB", 0, true},
	}
	for _, tc := range cases {
		got, err := ParseBytes(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseBytes(%q) = %d, want error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseBytes(%q) = (%d, %v), want (%d, nil)", tc.in, got, err, tc.want)
		}
	}
}

func TestPackEnabledAndExplain(t *testing.T) {
	cfg := Defaults()
	cfg.Commands.Disable = []string{"shred"}
	cfg.Commands.Packs = []string{"files", "git"}
	cfg.Paths.ProtectExtra = []string{"/opt/vault"}
	cfg.Sources["mode"] = "default"
	cfg.Honored["mode"] = true
	cfg.Sources["fail"] = "/home/user/.config/spotter-sh/config.toml"
	cfg.Honored["fail"] = false
	cfg.Sources["approval"] = "default"
	cfg.Honored["approval"] = true

	if cfg.PackEnabled("files", "shred") {
		t.Error("disabled command should return false")
	}
	if cfg.PackEnabled("", "shred") {
		t.Error("disabled command with empty pack should return false")
	}
	if !cfg.PackEnabled("", "rm") {
		t.Error("empty pack for non-disabled command should return true")
	}
	if !cfg.PackEnabled("git", "git") {
		t.Error("enabled pack should return true")
	}
	if cfg.PackEnabled("infra", "docker") {
		t.Error("disabled pack should return false")
	}

	out := cfg.Explain()
	for _, want := range []string{
		"mode = silent\n",
		"fail = closed\n",
		"thresholds.bulk_targets = 100\n",
		"paths.protect_extra = /opt/vault\n",
		"commands.packs = files, git\n",
		"commands.disable = shred\n",
		"source approval = default (honored)\n",
		"source fail = /home/user/.config/spotter-sh/config.toml (ignored)\n",
		"source mode = default (honored)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Explain() missing %q in:\n%s", want, out)
		}
	}
	if strings.Index(out, "source approval") > strings.Index(out, "source fail") ||
		strings.Index(out, "source fail") > strings.Index(out, "source mode") {
		t.Errorf("Explain() sources not sorted:\n%s", out)
	}
}

func TestRawDocLookupAndHas(t *testing.T) {
	var nilDoc *rawDoc
	if _, ok := nilDoc.lookup("mode"); ok {
		t.Error("nil doc lookup should return false")
	}
	empty := rawDoc{}
	if empty.has("mode") {
		t.Error("nil keys has should return false")
	}
	doc, err := parseTOML("scalar = 1\n[nested]\nval = true\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := doc.lookup("scalar.child"); ok {
		t.Error("lookup through non-table should return false")
	}
	if _, ok := doc.lookup("nested.missing"); ok {
		t.Error("lookup of missing leaf should return false")
	}
	if v, ok := doc.lookup("nested.val"); !ok || !v.b {
		t.Errorf("lookup nested.val = (%+v, %v), want true", v, ok)
	}
}

func TestParseTOMLEdgeCases(t *testing.T) {
	src := strings.Join([]string{
		`# leading comment`,
		`bare = 1GB # trailing comment`,
		`neg = -42`,
		`flag_t = true`,
		`flag_f = false`,
		`single = 'keep # and \n literal' # comment after single`,
		`double = "line1\n\t\"\\x#keep" # comment after double`,
		`empty_arr = []`,
		`arr = ["a,b", 'c,d', "e\"f", bare-item, 123,]`,
		`dotted.sub.k = "v"`,
		`overwrite = 1`,
		`[overwrite]`,
		`inner = "table"`,
		`[a.b]`,
		`c = 7`,
	}, "\n")
	doc, err := parseTOML(src)
	if err != nil {
		t.Fatalf("parseTOML valid: %v", err)
	}
	if v, ok := doc.lookup("bare"); !ok || v.s != "1GB" {
		t.Errorf("bare = %+v %v", v, ok)
	}
	if v, ok := doc.lookup("neg"); !ok || v.n != -42 || v.kind != "int" {
		t.Errorf("neg = %+v %v", v, ok)
	}
	if v, ok := doc.lookup("flag_t"); !ok || !v.b {
		t.Errorf("flag_t = %+v %v", v, ok)
	}
	if v, ok := doc.lookup("flag_f"); !ok || v.b {
		t.Errorf("flag_f = %+v %v", v, ok)
	}
	if v, ok := doc.lookup("single"); !ok || v.s != `keep # and \n literal` {
		t.Errorf("single = %q", v.s)
	}
	if v, ok := doc.lookup("double"); !ok || v.s != "line1\n\t\"\\x#keep" {
		t.Errorf("double = %q", v.s)
	}
	if v, ok := doc.lookup("empty_arr"); !ok || len(v.list) != 0 {
		t.Errorf("empty_arr = %+v", v)
	}
	if v, ok := doc.lookup("arr"); !ok || !reflect.DeepEqual(v.list, []string{"a,b", "c,d", `e"f`, "bare-item", "123"}) {
		t.Errorf("arr = %#v", v.list)
	}
	if v, ok := doc.lookup("dotted.sub.k"); !ok || v.s != "v" {
		t.Errorf("dotted.sub.k = %+v", v)
	}
	if v, ok := doc.lookup("overwrite.inner"); !ok || v.s != "table" {
		t.Errorf("overwrite.inner = %+v", v)
	}
	if v, ok := doc.lookup("a.b.c"); !ok || v.n != 7 {
		t.Errorf("a.b.c = %+v", v)
	}

	badInputs := []struct {
		name string
		src  string
	}{
		{"double bracket table", "[[items]]\na = 1\n"},
		{"closing bracket in table", "[a]b]\nx = 1\n"},
		{"missing equals", "justakey\n"},
		{"empty key", "= 1\n"},
		{"empty value", "k =\n"},
		{"unsupported value", "k = @@@\n"},
		{"short quote", "k = \"\n"},
		{"unterminated double quote", "k = \"abc\n"},
		{"unterminated single quote", "k = 'abc\n"},
		{"unterminated array", "k = [\"a\", \"b\"\n"},
		{"bad array item", "k = [\"ok\", @@@]\n"},
		{"bad last array item", "k = [@@@]\n"},
		{"key through non-table", "a = 1\na.b = 2\n"},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseTOML(tc.src); err == nil {
				t.Errorf("parseTOML(%q) succeeded, want error", tc.src)
			}
		})
	}
}
