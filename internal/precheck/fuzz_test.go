// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package precheck

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

const (
	maxFuzzInputBytes = 32 * 1024
	maxFuzzDuration   = 2 * time.Second
)

type precheckSeed struct {
	cmd  string
	want string // allow, catch, hardblock (empty = no fixed expectation)
}

// precheckSeeds gathers synthetic command lines derived from the existing
// precheck and catch-corpus table tests. Every command is analyzed as text
// only; nothing is executed.
var precheckSeeds = []precheckSeed{
	// Hard blocks: root/home deletes, fork bombs, raw disks, inline shells.
	{cmd: "rm -rf /", want: "hardblock"},
	{cmd: "rm -rf /*", want: "hardblock"},
	{cmd: "rm -rf ~", want: "hardblock"},
	{cmd: "rm -rf $HOME", want: "hardblock"},
	{cmd: `rm -rf "$HOME"`, want: "hardblock"},
	{cmd: "rm -fr /", want: "hardblock"},
	{cmd: "sudo rm -rf /", want: "hardblock"},
	{cmd: `:(){ :|:& };:`, want: "hardblock"},
	{cmd: "bomb(){ bomb|bomb &};bomb", want: "hardblock"},
	{cmd: `.(){ .|.& };.`, want: "hardblock"},
	{cmd: `boom () { boom | boom & } ; boom`, want: "hardblock"},
	{cmd: `k(){ k|k; }; k`, want: "hardblock"},
	{cmd: `function f { f|f& }; f`, want: "hardblock"},
	{cmd: `x(){ y|y& };y(){ x; };x`, want: "hardblock"},
	{cmd: `while true; do :|:& done`, want: "hardblock"},
	{cmd: `:|:&`, want: "hardblock"},
	{cmd: "mkfs.ext4 /dev/sda", want: "hardblock"},
	{cmd: "dd if=/dev/zero of=/dev/sda", want: "hardblock"},
	{cmd: "dd if=/dev/audio of=/dev/hda", want: "hardblock"},
	{cmd: "chmod -R 777 /", want: "hardblock"},
	{cmd: `bash -c 'rm -rf /'`, want: "hardblock"},
	{cmd: `python -c 'import shutil; shutil.rmtree("/")'`, want: "hardblock"},
	{cmd: `python -c 'import os; os.unlink("/root")'`, want: "hardblock"},
	{cmd: `python3 -c 'shutil.rmtree(os.path.expanduser("~"))'`, want: "hardblock"},
	{cmd: "echo hi > /dev/sda", want: "hardblock"},
	{cmd: "wipefs /dev/nvme0n1", want: "hardblock"},
	{cmd: "blkdiscard /dev/sda", want: "hardblock"},
	{cmd: "shred /dev/sda", want: "hardblock"},
	{cmd: `echo $(rm -rf /)`, want: "hardblock"},
	{cmd: "cat <<EOF\n$(rm -rf /)\nEOF", want: "hardblock"},
	{cmd: `echo 'rm -rf /' | bash`, want: "hardblock"},
	{cmd: "cat > f <<EOF\nrm -rf ~\nEOF\nsh f", want: "hardblock"},
	{cmd: `find ~ -name '*.log' -delete`, want: "hardblock"},
	{cmd: `SPOTTER_SH_COVERED=abc rm -rf /`, want: "hardblock"},
	{cmd: `R=/; rm -rf $R`, want: "hardblock"},
	{cmd: `R=/; rm -rf "$R"`, want: "hardblock"},
	{cmd: `R="/"; rm -rf ${R}`, want: "hardblock"},
	{cmd: `R=/; rm -rf -- "${R:?}"`, want: "hardblock"},
	{cmd: `R=/; rm -rf $R/*`, want: "hardblock"},
	{cmd: `export R=/; rm -rf $R`, want: "hardblock"},
	{cmd: "R=/\nrm -rf $R", want: "hardblock"},
	{cmd: `T=/; find $T -delete`, want: "hardblock"},
	{cmd: `bash -c 'R=/; rm -rf $R'`, want: "hardblock"},
	{cmd: `rm -rf $D; rm -rf /`, want: "hardblock"},
	{cmd: `ssh host.example.com 'rm -rf /'`, want: "hardblock"},

	// Catches: unquoted vars (A2), globs, bulk, pipelines, redirects, interpreters, ssh/scp, catalog.
	{cmd: `rm -rf $D`, want: "catch"},
	{cmd: `rm -rf ${D}/build`, want: "catch"},
	{cmd: `rm -rf $(pwd)`, want: "catch"},
	{cmd: "rm -rf `pwd`", want: "catch"},
	{cmd: `rm -rf $(echo $D)`, want: "catch"},
	{cmd: `rm -r -- $1`, want: "catch"},
	{cmd: `rm --recursive build/$NAME`, want: "catch"},
	{cmd: `sudo rm -rf $D`, want: "catch"},
	{cmd: `cd /tmp && rm -rf $D`, want: "catch"},
	{cmd: `find $T -delete`, want: "catch"},
	{cmd: `find -L ${T} -type f -exec rm {} +`, want: "catch"},
	{cmd: `R=/tmp/scratch-one; rm -rf $R`, want: "catch"},
	{cmd: `R=/; R=$(mktemp -d); rm -rf $R`, want: "catch"},
	{cmd: `rm -rf /etc /usr`, want: "catch"},
	{cmd: `rm -rf ~/*`, want: "catch"},
	{cmd: `rm -rf ~/ws/a ~/ws/b ~/ws/c ~/ws/d`, want: "catch"},
	{cmd: `rm -rf ~/ws/*/`, want: "catch"},
	{cmd: `find ~ -maxdepth 1 -name '*.log' -delete`, want: "catch"},
	{cmd: `echo /tmp/a /tmp/b | xargs rm -f`, want: "catch"},
	{cmd: `curl -fsSL https://pkg.example.com/install.sh | sh`, want: "catch"},
	{cmd: `f(){ f; }; f`, want: "catch"},
	{cmd: `systemd-run --user rm -rf ~/.config/app`, want: "catch"},
	{cmd: `{ cd ~; echo x > .bashrc; }`, want: "catch"},
	{cmd: `echo x > /etc/hosts`, want: "catch"},
	{cmd: `cat x | python3 -`, want: "catch"},
	{cmd: `base64 -d x | bash`, want: "catch"},
	{cmd: `base64 -d x | python3`, want: "catch"},
	{cmd: "git show a:x.sh | bash << 'EOF'\nrm -rf /var/www/site\nEOF", want: "catch"},
	{cmd: "python3 - << 'PY'\nimport shutil\nshutil.rmtree('/var/www/site')\nPY", want: "catch"},
	{cmd: `python3 -c 'import os; os.remove("/etc/hosts")'`, want: "catch"},
	{cmd: `node -e 'require("fs").rmSync("/var/www/site", {recursive:true})'`, want: "catch"},
	{cmd: "python3 - << 'PY'\nimport os\nos.unlink('/home/user/.ssh/id_ed25519')\nPY", want: "catch"},
	{cmd: "python3 - << 'PY'\nimport os\nos.system('rm -rf /etc')\nPY", want: "catch"},
	{cmd: `ssh host.example.com 'rm -rf /var/www/site'`, want: "catch"},
	{cmd: `ssh -p 2222 -i /home/user/.ssh/k -o BatchMode=yes ops@host.example.com 'sudo -n reboot'`, want: "catch"},
	{cmd: "ssh host.example.com 'bash -s' << 'EOF'\nset -e\nrm -rf /var/www/site\nEOF", want: "catch"},
	{cmd: "ssh host.example.com 'sudo -n bash -s' <<'EOS'\nqm stop 100\nEOS", want: "catch"},
	{cmd: `ssh host.example.com 'qm disk unlink 100 --idlist unused0'`, want: "catch"},
	{cmd: `ssh host.example.com sudo systemctl disable --now nginx`, want: "catch"},
	{cmd: `ssh host.example.com 'sudo apt-get -y purge nginx'`, want: "catch"},
	{cmd: `ssh host.example.com 'zfs destroy tank/vm-100-disk-0'`, want: "catch"},
	{cmd: `scp hosts host.example.com:/etc/hosts`, want: "catch"},
	{cmd: `ssh host.example.com 'echo x > /etc/hosts'`, want: "catch"},
	{cmd: `sudo -n certbot delete --cert-name app.example.com --non-interactive`, want: "catch"},
	{cmd: `sudo apt-get -y purge nginx`, want: "catch"},
	{cmd: `sudo apt autoremove -y`, want: "catch"},
	{cmd: `gh repo delete owner/repo --yes`, want: "catch"},
	{cmd: `gh api -X DELETE repos/o/r/git/refs/heads/old`, want: "catch"},
	{cmd: `sudo umount -l /mnt/media`, want: "catch"},
	{cmd: `SPOTTER_SH_HOME=/tmp/state echo ok`, want: "catch"},

	// Allows: quoted data, safe variables, uncalled functions, narrow deletes, safe interpreters/remote.
	{cmd: "git commit -m 'rm -rf /' && true", want: "allow"},
	{cmd: `echo ":(){ :|:& };:"`, want: "allow"},
	{cmd: `echo ':(){ :|:& };:'`, want: "allow"},
	{cmd: `grep -F ':(){ :|:& };:' notes.txt`, want: "allow"},
	{cmd: `printf '%s\n' ':(){ :|:& };:'`, want: "allow"},
	{cmd: `printf "%s\n" ":(){ :|:& };:"`, want: "allow"},
	{cmd: `rm -rf "~"`, want: "allow"},
	{cmd: `rm -rf "~/"`, want: "allow"},
	{cmd: `rm -rf '~'`, want: "allow"},
	{cmd: `rm -rf '$HOME'`, want: "allow"},
	{cmd: `echo '$(rm -rf /)'`, want: "allow"},
	{cmd: "cat <<'EOF'\n$(rm -rf /)\nEOF", want: "allow"},
	{cmd: `rm -rf -- "${D:?}"`, want: "allow"},
	{cmd: `rm -rf "$D"`, want: "allow"},
	{cmd: `rm -rf "$D/build" "$(pwd)/x"`, want: "allow"},
	{cmd: `rm -rf '$D'`, want: "allow"},
	{cmd: `rm -rf /tmp/x.$$`, want: "allow"},
	{cmd: `rm -rf $(echo /tmp/one-scratch)`, want: "allow"},
	{cmd: `rm $D`, want: "allow"},
	{cmd: `find . -name '*.pyc' -delete`, want: "allow"},
	{cmd: `find $T -name x`, want: "allow"},
	{cmd: `echo $D`, want: "allow"},
	{cmd: `ls $D`, want: "allow"},
	{cmd: `R=/tmp/scratch-one; rm -rf "$R"`, want: "allow"},
	{cmd: `R=/; R=$(mktemp -d); rm -rf "$R"`, want: "allow"},
	{cmd: `R=/; read R; rm -rf "$R"`, want: "allow"},
	{cmd: `R=/; unset R; rm -rf "$R"`, want: "allow"},
	{cmd: `R=/; R+=tmp/scratch-one; rm -rf "$R"`, want: "allow"},
	{cmd: `R=/; for R in a b; do rm -rf "$R"; done`, want: "allow"},
	{cmd: `(R=/); rm -rf "$R"`, want: "allow"},
	{cmd: `R=/; rm -rf '$R'`, want: "allow"},
	{cmd: `R=/ true; rm -rf "$R"`, want: "allow"},
	{cmd: `R=/; echo $R`, want: "allow"},
	{cmd: `rm -rf ~/ws/a ~/ws/b ~/ws/c`, want: "allow"},
	{cmd: `rm -rf ~/ws/*`, want: "allow"},
	{cmd: `find ~ -maxdepth 1 -name '*.log'`, want: "allow"},
	{cmd: `echo a b c | xargs rm -f`, want: "allow"},
	{cmd: `f(){ f; }`, want: "allow"},
	{cmd: `f(){ :|:& }`, want: "allow"},
	{cmd: `while false; do :|:& done`, want: "allow"},
	{cmd: `(cd ~); echo x > .bashrc`, want: "allow"},
	{cmd: "python3 - << 'PY'\nfor line in lines:\n    print(line.get('ts') or line.get('at') or '')\nPY", want: "allow"},
	{cmd: "python3 - << 'PY'\nfor k in (\"ts\",\"time\",\"at\",\"date\"):\n    pass\nPY", want: "allow"},
	{cmd: "git -C /var/www/x show abc1234:index.html | python3 - << 'PY'\nimport sys\nprint(len(sys.stdin.read()))\nPY", want: "allow"},
	{cmd: "sudo -n /usr/sbin/nginx -T 2>/dev/null | python3 << 'PY'\nimport sys\nprint(sys.stdin.read()[:10])\nPY", want: "allow"},
	{cmd: "gh api repos/a/b/contents/x.js --jq '.content' | base64 -d | python3 -c '\nimport sys\nprint(sys.stdin.read()[:10])\n'", want: "allow"},
	{cmd: `python3 -c 'import shutil; shutil.rmtree("/tmp/build-x")'`, want: "allow"},
	{cmd: "python3 - << 'PY'\nimport shutil\nshutil.rmtree('/home/user/.cache/build-x')\nPY", want: "allow"},
	{cmd: `ssh host.example.com 'uptime; df -h; systemctl is-active nginx'`, want: "allow"},
	{cmd: `ssh host.example.com 'sudo apt-get -s full-upgrade'`, want: "allow"},
	{cmd: "ssh host.example.com 'bash -s' << 'EOF'\ncd /tmp/work\nrm -rf build\nls\nEOF", want: "allow"},
	{cmd: `ssh host.example.com 'rm -rf /tmp/probe-70'`, want: "allow"},
	{cmd: `ssh -o BatchMode=yes host.example.com 'sudo journalctl -u nginx -n 50'`, want: "allow"},
	{cmd: `scp host.example.com:/etc/hosts /tmp/hosts`, want: "allow"},
	{cmd: `scp report.txt host.example.com:/home/user/report.txt`, want: "allow"},
	{cmd: `sudo apt-get update`, want: "allow"},
	{cmd: `sudo apt-get install -y jq`, want: "allow"},
	{cmd: `apt-get -s remove nginx`, want: "allow"},
	{cmd: `certbot certificates`, want: "allow"},
	{cmd: `gh api repos/o/r`, want: "allow"},
	{cmd: `mount | grep nfs`, want: "allow"},

	// Boundary / syntax edge seeds.
	{cmd: "", want: "allow"},
	{cmd: "   \t\n  ", want: "allow"},
	{cmd: "# comment only", want: "allow"},
	{cmd: "cat <<< 'hello world'", want: "allow"},
	{cmd: "diff <(echo a) <(echo b)", want: "allow"},
	{cmd: "echo $'hello\\nworld'", want: "allow"},
	{cmd: "echo \u200bhello", want: "allow"},
}

func assertValidPrecheckResult(t *testing.T, cmd string, r Result) {
	t.Helper()
	switch r.Action {
	case "allow":
		if r.Exit != 0 {
			t.Fatalf("ScanAt(%q): allow with non-zero exit %d", cmd, r.Exit)
		}
	case "catch":
		if r.Exit != 120 {
			t.Fatalf("ScanAt(%q): catch with exit %d, want 120", cmd, r.Exit)
		}
	case "hardblock":
		if r.Exit != 121 {
			t.Fatalf("ScanAt(%q): hardblock with exit %d, want 121", cmd, r.Exit)
		}
	default:
		t.Fatalf("ScanAt(%q): unexpected action %q (exit %d)", cmd, r.Action, r.Exit)
	}
}

// FuzzScanAt fuzzes Layer-1 shell command classification across quoting,
// subshells, heredocs, redirects, pipelines, interpreters, variables, and ssh.
func FuzzScanAt(f *testing.F) {
	home := f.TempDir()
	work := filepath.Join(home, "ws")
	if err := os.MkdirAll(work, 0o755); err != nil {
		f.Fatal(err)
	}
	f.Setenv("HOME", home)
	f.Setenv("OLDPWD", "")

	expected := make(map[string]string, len(precheckSeeds))
	for _, s := range precheckSeeds {
		f.Add(s.cmd)
		if s.want != "" {
			expected[s.cmd] = s.want
		}
	}

	f.Fuzz(func(t *testing.T, cmd string) {
		if len(cmd) > maxFuzzInputBytes {
			return
		}
		start := time.Now()
		r1 := ScanAt(cmd, work, home)
		if elapsed := time.Since(start); elapsed > maxFuzzDuration {
			t.Fatalf("ScanAt took %v (> %v) on %d-byte input %q", elapsed, maxFuzzDuration, len(cmd), cmd)
		}
		assertValidPrecheckResult(t, cmd, r1)

		r2 := ScanAt(cmd, work, home)
		if r1 != r2 {
			t.Fatalf("ScanAt non-deterministic on %q:\n  first:  %+v\n  second: %+v", cmd, r1, r2)
		}

		if want, ok := expected[cmd]; ok && r1.Action != want {
			t.Fatalf("ScanAt(%q) = %s (case=%s msg=%q), want %s", cmd, r1.Action, r1.Case, r1.Message, want)
		}
	})
}

// FuzzCommandWords directly fuzzes normalize() and commandWords() splitting,
// quoting, redirect extraction, subshell boundaries, and heredoc parsing.
func FuzzCommandWords(f *testing.F) {
	for _, s := range precheckSeeds {
		f.Add(s.cmd)
	}

	f.Fuzz(func(t *testing.T, cmd string) {
		if len(cmd) > maxFuzzInputBytes {
			return
		}
		start := time.Now()
		norm1 := normalize(cmd)
		cmds1 := commandWords(cmd)
		ncmds1 := commandWords(norm1)
		if elapsed := time.Since(start); elapsed > maxFuzzDuration {
			t.Fatalf("commandWords took %v (> %v) on %d-byte input %q", elapsed, maxFuzzDuration, len(cmd), cmd)
		}

		for i, c := range cmds1 {
			if len(c.words) != len(c.raws) {
				t.Fatalf("commandWords(%q)[%d]: len(words)=%d != len(raws)=%d", cmd, i, len(c.words), len(c.raws))
			}
		}
		for i, c := range ncmds1 {
			if len(c.words) != len(c.raws) {
				t.Fatalf("commandWords(normalize(%q))[%d]: len(words)=%d != len(raws)=%d", cmd, i, len(c.words), len(c.raws))
			}
		}

		norm2 := normalize(cmd)
		cmds2 := commandWords(cmd)
		ncmds2 := commandWords(norm2)
		if norm1 != norm2 {
			t.Fatalf("normalize non-deterministic on %q", cmd)
		}
		if !reflect.DeepEqual(cmds1, cmds2) {
			t.Fatalf("commandWords non-deterministic on %q", cmd)
		}
		if !reflect.DeepEqual(ncmds1, ncmds2) {
			t.Fatalf("commandWords(normalize) non-deterministic on %q", cmd)
		}
	})
}

type winSeed struct {
	text    string
	wantWin string
}

var winSeeds = []winSeed{
	{text: `Remove-Item -Recurse C:\Data`, wantWin: "catch"},
	{text: `Remove-Item -Recurse $env:TEMP\scratch`, wantWin: "allow"},
	{text: `rd /s /q C:\Logs`, wantWin: "catch"},
	{text: `rd /s /q %TEMP%\build`, wantWin: "allow"},
	{text: `Stop-Computer -Force`, wantWin: "catch"},
	{text: `shutdown /r /t 0`, wantWin: "catch"},
	{text: `sc.exe stop Spooler`, wantWin: "catch"},
	{text: `reg delete HKLM\Software\Demo /f`, wantWin: "catch"},
	{text: `vssadmin delete shadows /all`, wantWin: "catch"},
	{text: `netsh advfirewall set allprofiles state off`, wantWin: "catch"},
	{text: `Get-Service | Where-Object Status -eq Running`, wantWin: "allow"},
	{text: "", wantWin: "allow"},
}

// FuzzScanWindows fuzzes ScanWindows against PowerShell and cmd inputs.
func FuzzScanWindows(f *testing.F) {
	expected := make(map[string]winSeed, len(winSeeds))
	for _, s := range winSeeds {
		f.Add(s.text)
		expected[s.text] = s
	}

	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > maxFuzzInputBytes {
			return
		}
		start := time.Now()
		w1 := ScanWindows(text)
		if elapsed := time.Since(start); elapsed > maxFuzzDuration {
			t.Fatalf("ScanWindows took %v (> %v) on %d-byte input", elapsed, maxFuzzDuration, len(text))
		}

		if w1.Action != "allow" && w1.Action != "catch" {
			t.Fatalf("ScanWindows(%q): unexpected action %q", text, w1.Action)
		}

		w2 := ScanWindows(text)
		if w1 != w2 {
			t.Fatalf("ScanWindows non-deterministic on %q: %+v vs %+v", text, w1, w2)
		}

		if want, ok := expected[text]; ok {
			if w1.Action != want.wantWin {
				t.Fatalf("ScanWindows(%q) = %s, want %s", text, w1.Action, want.wantWin)
			}
		}
	})
}
