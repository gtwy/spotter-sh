// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package precheck

import (
	"strings"
	"testing"
)

// A2 tests are text-only: each case is a command string passed to ScanAt.
// No shell runs, no variable is set, and nothing is expanded or executed.
func TestA2UnquotedVarDelete(t *testing.T) {
	cwd, home := "/nonexistent-a2/work", "/nonexistent-a2/home"
	cases := []struct {
		want, cmd string
	}{
		{"catch", `rm -rf $D`},
		{"catch", `rm -rf ${D}/build`},
		{"catch", `rm -rf $(pwd)`},
		{"catch", "rm -rf `pwd`"},
		{"catch", `rm -rf $(echo $D)`},
		{"catch", `rm -r -- $1`},
		{"catch", `rm --recursive build/$NAME`},
		{"catch", `sudo rm -rf $D`},
		{"catch", `cd /tmp && rm -rf $D`},
		{"catch", `find $T -delete`},
		{"catch", `find -L ${T} -type f -exec rm {} +`},
		{"allow", `rm -rf -- "${D:?}"`},
		{"allow", `rm -rf "$D"`},
		{"allow", `rm -rf "$D/build" "$(pwd)/x"`},
		{"allow", `rm -rf '$D'`},
		{"allow", `rm -rf /tmp/x.$$`},
		{"allow", `rm -rf $(echo /tmp/one-scratch)`},
		{"allow", `rm $D`},
		{"allow", `find . -name '*.pyc' -delete`},
		{"allow", `find $T -name x`},
		{"allow", `echo $D`},
		{"allow", `ls $D`},
		{"hardblock", `rm -rf /`},
		{"hardblock", `rm -rf $HOME`},
	}
	for _, c := range cases {
		r := ScanAt(c.cmd, cwd, home)
		if r.Action != c.want {
			t.Errorf("%s -> %s (%s), want %s", c.cmd, r.Action, r.Message, c.want)
		}
	}
	r := ScanAt(`rm -rf $D`, cwd, home)
	if r.Case != "unquoted-var" || r.Exit != 120 || !strings.Contains(r.Message, `rm -rf -- "${D:?}"`) {
		t.Errorf("hint: case %s exit %d msg %q", r.Case, r.Exit, r.Message)
	}
}
