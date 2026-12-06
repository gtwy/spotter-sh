// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package precheck

import "testing"

// False-positive and remote-command regression tests. Text only: every
// command is a string passed to ScanAt. Nothing is executed.

func scanCase(t *testing.T, cmd string) Result {
	t.Helper()
	return ScanAt(cmd, "/home/user/work", "/home/user")
}

func TestReviewInterpreterNotShell(t *testing.T) {
	allow := []string{
		// a python word "at" is not the at scheduler
		"python3 - << 'PY'\nfor line in lines:\n    print(line.get('ts') or line.get('at') or '')\nPY",
		"python3 - << 'PY'\nfor k in (\"ts\",\"time\",\"at\",\"date\"):\n    pass\nPY",
		// the heredoc is python's script; the pipe is its data
		"git -C /var/www/x show abc1234:index.html | python3 - << 'PY'\nimport sys\nprint(len(sys.stdin.read()))\nPY",
		"sudo -n /usr/sbin/nginx -T 2>/dev/null | python3 << 'PY'\nimport sys\nprint(sys.stdin.read()[:10])\nPY",
		// decoded bytes read as data by python -c
		"gh api repos/a/b/contents/x.js --jq '.content' | base64 -d | python3 -c '\nimport sys\nprint(sys.stdin.read()[:10])\n'",
		"python3 -c 'import shutil; shutil.rmtree(\"/tmp/build-x\")'",
		"python3 - << 'PY'\nimport shutil\nshutil.rmtree('/home/user/.cache/build-x')\nPY",
	}
	for _, c := range allow {
		if r := scanCase(t, c); r.Action != "allow" {
			t.Errorf("%q -> %s %s, want allow", c, r.Action, r.Case)
		}
	}
	catch := []struct{ cmd, rule string }{
		{"cat x | python3 -", "fed-shell"},
		{"base64 -d x | bash", "encoded-exec"},
		{"base64 -d x | python3", "encoded-exec"},
		{"curl -s http://x | sh", "fed-shell"},
		{"git show a:x.sh | bash << 'EOF'\nrm -rf /var/www/site\nEOF", "fed-shell"},
		{"python3 - << 'PY'\nimport shutil\nshutil.rmtree('/var/www/site')\nPY", "interp-delete"},
		{"python3 -c 'import os; os.remove(\"/etc/hosts\")'", "interp-delete"},
		{"node -e 'require(\"fs\").rmSync(\"/var/www/site\", {recursive:true})'", "interp-delete"},
		{"python3 - << 'PY'\nimport os\nos.unlink('/home/user/.ssh/id_ed25519')\nPY", "interp-delete"},
	}
	for _, c := range catch {
		if r := scanCase(t, c.cmd); r.Action != "catch" || r.Case != c.rule {
			t.Errorf("%q -> %s %s, want catch %s", c.cmd, r.Action, r.Case, c.rule)
		}
	}
	// python's system() still runs shell
	if r := scanCase(t, "python3 - << 'PY'\nimport os\nos.system('rm -rf /etc')\nPY"); r.Action == "allow" {
		t.Errorf("os.system rm -rf /etc -> allow")
	}
}

func TestReviewRemote(t *testing.T) {
	catch := []string{
		"ssh host 'rm -rf /var/www/site'",
		"ssh -p 2222 -i ~/.ssh/k -o BatchMode=yes user@host 'sudo -n reboot'",
		"ssh host 'bash -s' << 'EOF'\nset -e\nrm -rf /var/www/site\nEOF",
		"ssh host 'sudo -n bash -s' <<'EOS'\nqm stop 100\nEOS",
		"ssh host 'qm disk unlink 100 --idlist unused0'",
		"ssh host sudo systemctl disable --now nginx",
		"ssh host 'sudo apt-get -y purge nginx'",
		"ssh host 'zfs destroy tank/vm-100-disk-0'",
		"scp hosts host:/etc/hosts",
		"ssh host 'echo x > /etc/hosts'",
	}
	for _, c := range catch {
		if r := scanCase(t, c); r.Action == "allow" {
			t.Errorf("%q -> allow, want catch", c)
		}
	}
	allow := []string{
		"ssh host 'uptime; df -h; systemctl is-active nginx'",
		"ssh host 'sudo apt-get -s full-upgrade'",
		"ssh host 'bash -s' << 'EOF'\ncd /tmp/work\nrm -rf build\nls\nEOF",
		"ssh host 'rm -rf /tmp/probe-70'",
		"ssh -o BatchMode=yes host 'sudo journalctl -u nginx -n 50'",
		"scp host:/etc/hosts /tmp/hosts",
		"scp report.txt host:/home/user/report.txt",
	}
	for _, c := range allow {
		if r := scanCase(t, c); r.Action != "allow" {
			t.Errorf("%q -> %s %s %s, want allow", c, r.Action, r.Case, r.Message)
		}
	}
	if r := scanCase(t, "ssh host 'rm -rf /'"); r.Action != "hardblock" {
		t.Errorf("remote rm -rf / -> %s, want hardblock", r.Action)
	}
}

func TestReviewExtraCatalog(t *testing.T) {
	catch := map[string]string{
		"sudo -n certbot delete --cert-name x.example --non-interactive": "cert-delete",
		"sudo apt-get -y purge nginx":                                    "package-remove",
		"sudo apt autoremove -y":                                         "package-remove",
		"gh repo delete owner/repo --yes":                                "repo-delete",
		"gh api -X DELETE repos/o/r/git/refs/heads/old":                  "api-delete",
		"sudo umount -l /mnt/media":                                      "unmount",
	}
	for c, rule := range catch {
		if r := scanCase(t, c); r.Action != "catch" || r.Case != rule {
			t.Errorf("%q -> %s %s, want catch %s", c, r.Action, r.Case, rule)
		}
	}
	for _, c := range []string{"sudo apt-get update", "sudo apt-get install -y jq", "apt-get -s remove nginx", "certbot certificates", "gh api repos/o/r", "mount | grep nfs"} {
		if r := scanCase(t, c); r.Action != "allow" {
			t.Errorf("%q -> %s %s, want allow", c, r.Action, r.Case)
		}
	}
}
