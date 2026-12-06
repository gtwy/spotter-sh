// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package hook

import (
	"testing"

	"github.com/gtwy/spotter-sh/internal/precheck"
	"github.com/gtwy/spotter-sh/internal/silentlog"
)

func TestTestBinaryNeverWritesLiveLog(t *testing.T) {
	t.Setenv("SPOTTER_SH_SILENT_LOG", "")
	t.Setenv("HOME", t.TempDir())
	if p := SilentLogPath(t.TempDir()); p != "" {
		t.Fatalf("test binary would write %s", p)
	}
}

func TestBypassRelabelsCatchNotHardblock(t *testing.T) {
	var rec silentlog.Record
	applyVerdict(&rec, precheck.Result{Action: "catch", Case: "remote", Message: "m"}, "checked: weekly log prune")
	if rec.Verdict != "bypassed" || rec.Rule != "remote" {
		t.Fatalf("catch with bypass -> %s %s", rec.Verdict, rec.Rule)
	}
	rec = silentlog.Record{}
	applyVerdict(&rec, precheck.Result{Action: "hardblock", Case: "rm-root"}, "reason")
	if rec.Verdict != "hardblock" {
		t.Fatalf("hardblock with bypass -> %s", rec.Verdict)
	}
	rec = silentlog.Record{Verdict: "pass"}
	applyVerdict(&rec, precheck.Result{Action: "allow"}, "reason")
	if rec.Verdict != "pass" {
		t.Fatalf("allow with bypass -> %s", rec.Verdict)
	}
}

func TestToolRecord(t *testing.T) {
	cases := []struct {
		n    ToolNote
		want string
	}{
		{ToolNote{Kind: "aws-ssm", Target: "i-1", Shell: "sh", Text: "sudo reboot"}, "catch"},
		{ToolNote{Kind: "aws-ssm", Target: "i-1", Shell: "sh", Text: "df -h; uptime"}, "pass"},
		{ToolNote{Kind: "aws-ssm", Target: "i-1", Shell: "powershell", Text: "Remove-Item C:\\inetpub\\site -Recurse -Force"}, "catch"},
		{ToolNote{Kind: "aws-ssm", Target: "i-1", Shell: "powershell", Text: "Remove-Item $env:TEMP\\x -Recurse"}, "pass"},
		{ToolNote{Kind: "remote-cmd", Target: "host-1", Shell: "cmd", Text: "shutdown /r /t 0"}, "catch"},
		{ToolNote{Kind: "remote-cmd", Target: "host-1", Shell: "cmd", Text: "tasklist"}, "pass"},
	}
	for _, c := range cases {
		rec := ToolRecord(c.n)
		if rec.Verdict != c.want || rec.Layer != "tool" {
			t.Errorf("%q -> %s/%s, want %s", c.n.Text, rec.Verdict, rec.Layer, c.want)
		}
	}
}
