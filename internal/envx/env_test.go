// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package envx

import (
	"os"
	"reflect"
	"testing"
)

func clearPair(t *testing.T, suffix string) {
	t.Helper()
	// Register restore hooks via t.Setenv before unsetting so tests stay isolated.
	t.Setenv(Name(suffix), "")
	t.Setenv(LegacyName(suffix), "")
	if err := os.Unsetenv(Name(suffix)); err != nil {
		t.Fatalf("unset %s: %v", Name(suffix), err)
	}
	if err := os.Unsetenv(LegacyName(suffix)); err != nil {
		t.Fatalf("unset %s: %v", LegacyName(suffix), err)
	}
}

func TestSuffixNameAndLegacyName(t *testing.T) {
	cases := []struct {
		in         string
		wantSuffix string
		wantName   string
		wantLegacy string
	}{
		{"MODE", "MODE", "SPOTTER_SH_MODE", "SHELLSPOTTER_MODE"},
		{"SPOTTER_SH_MODE", "MODE", "SPOTTER_SH_MODE", "SHELLSPOTTER_MODE"},
		{"SHELLSPOTTER_MODE", "MODE", "SPOTTER_SH_MODE", "SHELLSPOTTER_MODE"},
		{"", "", "SPOTTER_SH_", "SHELLSPOTTER_"},
		{"SPOTTER_SH_", "", "SPOTTER_SH_", "SHELLSPOTTER_"},
		{"SHELLSPOTTER_", "", "SPOTTER_SH_", "SHELLSPOTTER_"},
		{"SPOTTER_SH_SPOTTER_SH_X", "SPOTTER_SH_X", "SPOTTER_SH_SPOTTER_SH_X", "SHELLSPOTTER_SPOTTER_SH_X"},
		{"spotter_sh_mode", "spotter_sh_mode", "SPOTTER_SH_spotter_sh_mode", "SHELLSPOTTER_spotter_sh_mode"},
	}
	for _, tc := range cases {
		if got := Suffix(tc.in); got != tc.wantSuffix {
			t.Errorf("Suffix(%q) = %q, want %q", tc.in, got, tc.wantSuffix)
		}
		if got := Name(tc.in); got != tc.wantName {
			t.Errorf("Name(%q) = %q, want %q", tc.in, got, tc.wantName)
		}
		if got := LegacyName(tc.in); got != tc.wantLegacy {
			t.Errorf("LegacyName(%q) = %q, want %q", tc.in, got, tc.wantLegacy)
		}
	}
}

func TestLookupAndGetPrecedence(t *testing.T) {
	const key = "UNIT_TEST_PRECEDENCE"
	cases := []struct {
		name      string
		setCur    bool
		curVal    string
		setLegacy bool
		legacyVal string
		wantVal   string
		wantOK    bool
	}{
		{name: "neither set", wantVal: "", wantOK: false},
		{name: "only current set", setCur: true, curVal: "enforce", wantVal: "enforce", wantOK: true},
		{name: "only legacy set", setLegacy: true, legacyVal: "silent", wantVal: "silent", wantOK: true},
		{name: "both set current wins", setCur: true, curVal: "enforce", setLegacy: true, legacyVal: "silent", wantVal: "enforce", wantOK: true},
		{name: "empty current wins over legacy", setCur: true, curVal: "", setLegacy: true, legacyVal: "silent", wantVal: "", wantOK: true},
		{name: "empty legacy present", setLegacy: true, legacyVal: "", wantVal: "", wantOK: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearPair(t, key)
			if tc.setCur {
				t.Setenv(Name(key), tc.curVal)
			}
			if tc.setLegacy {
				t.Setenv(LegacyName(key), tc.legacyVal)
			}
			for _, query := range []string{key, Name(key), LegacyName(key)} {
				gotVal, gotOK := Lookup(query)
				if gotVal != tc.wantVal || gotOK != tc.wantOK {
					t.Errorf("Lookup(%q) = (%q, %v), want (%q, %v)", query, gotVal, gotOK, tc.wantVal, tc.wantOK)
				}
				if got := Get(query); got != tc.wantVal {
					t.Errorf("Get(%q) = %q, want %q", query, got, tc.wantVal)
				}
			}
		})
	}
}

func TestSetAndUnset(t *testing.T) {
	const key = "UNIT_TEST_SET_UNSET"
	clearPair(t, key)

	t.Setenv(LegacyName(key), "legacy-val")
	if err := Set(LegacyName(key), "current-val"); err != nil {
		t.Fatalf("Set failed: %v", err)
	}
	if got, ok := os.LookupEnv(Name(key)); !ok || got != "current-val" {
		t.Fatalf("expected current var set to current-val, got (%q, %v)", got, ok)
	}
	if got, ok := os.LookupEnv(LegacyName(key)); !ok || got != "legacy-val" {
		t.Fatalf("expected legacy var left intact, got (%q, %v)", got, ok)
	}

	if err := Unset(key); err != nil {
		t.Fatalf("Unset failed: %v", err)
	}
	if _, ok := os.LookupEnv(Name(key)); ok {
		t.Fatalf("expected %s to be unset", Name(key))
	}
	if _, ok := os.LookupEnv(LegacyName(key)); ok {
		t.Fatalf("expected %s to be unset", LegacyName(key))
	}
	if _, ok := Lookup(key); ok {
		t.Fatalf("Lookup still reported present after Unset")
	}

	// Unsetting an already-absent pair succeeds.
	if err := Unset(Name(key)); err != nil {
		t.Fatalf("second Unset failed: %v", err)
	}

	// Invalid variable name with '=' returns an error on both Unix and Windows.
	if err := Set("BAD=NAME", "v"); err == nil {
		t.Fatalf("expected Set with '=' in name to fail")
	}
}

func TestMapGet(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		query   string
		wantVal string
		wantOK  bool
	}{
		{name: "nil map", env: nil, query: "MODE", wantVal: "", wantOK: false},
		{name: "empty map", env: map[string]string{}, query: "MODE", wantVal: "", wantOK: false},
		{name: "current only", env: map[string]string{"SPOTTER_SH_MODE": "enforce"}, query: "MODE", wantVal: "enforce", wantOK: true},
		{name: "legacy only", env: map[string]string{"SHELLSPOTTER_MODE": "silent"}, query: "SPOTTER_SH_MODE", wantVal: "silent", wantOK: true},
		{name: "both set current wins", env: map[string]string{"SPOTTER_SH_MODE": "enforce", "SHELLSPOTTER_MODE": "silent"}, query: "SHELLSPOTTER_MODE", wantVal: "enforce", wantOK: true},
		{name: "empty current wins over legacy", env: map[string]string{"SPOTTER_SH_MODE": "", "SHELLSPOTTER_MODE": "silent"}, query: "MODE", wantVal: "", wantOK: true},
		{name: "other key absent", env: map[string]string{"SPOTTER_SH_HOOK": "/tmp/s"}, query: "MODE", wantVal: "", wantOK: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotVal, gotOK := MapGet(tc.env, tc.query)
			if gotVal != tc.wantVal || gotOK != tc.wantOK {
				t.Errorf("MapGet(%v, %q) = (%q, %v), want (%q, %v)", tc.env, tc.query, gotVal, gotOK, tc.wantVal, tc.wantOK)
			}
		})
	}
}

func TestHasPrefixAndStrip(t *testing.T) {
	prefixCases := []struct {
		entry string
		name  string
		want  bool
	}{
		{"SPOTTER_SH_MODE=enforce", "MODE", true},
		{"SPOTTER_SH_MODE=enforce", "SPOTTER_SH_MODE", true},
		{"SPOTTER_SH_MODE=enforce", "SHELLSPOTTER_MODE", true},
		{"SHELLSPOTTER_MODE=silent", "MODE", true},
		{"SPOTTER_SH_MODE=", "MODE", true},
		{"SPOTTER_SH_MODE_EXTRA=1", "MODE", false},
		{"SPOTTER_SH_MODE", "MODE", false},
		{"PATH=/usr/bin", "MODE", false},
	}
	for _, tc := range prefixCases {
		if got := HasPrefix(tc.entry, tc.name); got != tc.want {
			t.Errorf("HasPrefix(%q, %q) = %v, want %v", tc.entry, tc.name, got, tc.want)
		}
	}

	in := []string{
		"PATH=/usr/bin",
		"SPOTTER_SH_MODE=enforce",
		"SPOTTER_SH_MODE2=keep",
		"SHELLSPOTTER_MODE=silent",
		"HOME=/home/user",
	}
	orig := append([]string(nil), in...)
	got := Strip(in, "MODE")
	want := []string{"PATH=/usr/bin", "SPOTTER_SH_MODE2=keep", "HOME=/home/user"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Strip = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(in, orig) {
		t.Fatalf("Strip mutated input slice: %v", in)
	}
	if empty := Strip(nil, "MODE"); empty == nil || len(empty) != 0 {
		t.Fatalf("Strip(nil) = %#v, want empty non-nil slice", empty)
	}
}
