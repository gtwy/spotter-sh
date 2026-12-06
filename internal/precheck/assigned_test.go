// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package precheck

import "testing"

// Rule order: a hard block wins over the approvable unquoted-variable
// catch. Text-only: each case is a command string passed to ScanAt. No
// shell runs, no variable is set, and nothing is expanded or executed.
func TestAssignedDeleteHardBlockWins(t *testing.T) {
	cwd, home := "/nonexistent-order/work", "/nonexistent-order/home"
	cases := []struct {
		want, cmd string
	}{
		{"hardblock", `R=/; rm -rf $R`},
		{"hardblock", `R=/; rm -rf "$R"`},
		{"hardblock", `R="/"; rm -rf ${R}`},
		{"hardblock", `R=/; rm -rf -- "${R:?}"`},
		{"hardblock", `R=/; rm -rf $R/*`},
		{"hardblock", `export R=/; rm -rf $R`},
		{"hardblock", `R=/
rm -rf $R`},
		{"hardblock", `T=/; find $T -delete`},
		{"hardblock", `bash -c 'R=/; rm -rf $R'`},
		// A later hard block wins over an earlier unquoted catch.
		{"hardblock", `rm -rf $D; rm -rf /`},
		// Not root: the unquoted catch still answers, and quoted is allowed.
		{"catch", `R=/tmp/scratch-one; rm -rf $R`},
		{"allow", `R=/tmp/scratch-one; rm -rf "$R"`},
		// The name no longer holds the literal.
		{"catch", `R=/; R=$(mktemp -d); rm -rf $R`},
		{"allow", `R=/; R=$(mktemp -d); rm -rf "$R"`},
		{"allow", `R=/; read R; rm -rf "$R"`},
		{"allow", `R=/; unset R; rm -rf "$R"`},
		{"allow", `R=/; R+=tmp/scratch-one; rm -rf "$R"`},
		{"allow", `R=/; for R in a b; do rm -rf "$R"; done`},
		{"allow", `(R=/); rm -rf "$R"`},
		// Single quotes are a literal name, and a prefix assignment is not
		// a shell variable for the next command.
		{"allow", `R=/; rm -rf '$R'`},
		{"allow", `R=/ true; rm -rf "$R"`},
		{"allow", `R=/; echo $R`},
	}
	for _, c := range cases {
		r := ScanAt(c.cmd, cwd, home)
		if r.Action != c.want {
			t.Errorf("%q -> %s (%s), want %s", c.cmd, r.Action, r.Message, c.want)
		}
	}
	r := ScanAt(`R=/; rm -rf $R`, cwd, home)
	if r.Exit != 121 || r.Approve || r.Case != "rm-root" {
		t.Errorf("exit %d approve %v case %s", r.Exit, r.Approve, r.Case)
	}
}
