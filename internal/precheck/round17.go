// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package precheck

import (
	"path/filepath"
	"strings"
)

// Remote ssh/scp and extra-catalog command checks: commands this host sends
// to another host, and a few local commands outside the shim catalog.
//
// The shim only sees commands that run here. ssh host 'cmd' and
// ssh host 'bash -s' <<EOF ... EOF run their script on the remote host, so
// the text is judged here instead: the same Layer-1 rules, plus the
// destructive classes the shim would catch locally (recursive rm, reboot,
// package removal, service stop, VM and pool destroy, disk tools).

// judgeRemote judges the remote script of every ssh in command.
func judgeRemote(command string, depth int) (Result, bool) {
	if depth > 6 {
		return Result{}, false
	}
	for _, c := range commandWords(command) {
		if c.openSub || c.closeSub || len(c.words) == 0 {
			continue
		}
		i := commandStart(c.words)
		if i >= len(c.words) {
			continue
		}
		switch base(unq(c.words[i])) {
		case "ssh":
			host, remote, ok := sshRemote(c.words[i+1:])
			if !ok {
				continue
			}
			script := remote
			if body := ownCode(c); strings.TrimSpace(body) != "" && (strings.TrimSpace(remote) == "" || remoteReadsStdin(remote)) {
				script = body
			}
			if strings.TrimSpace(script) == "" {
				continue
			}
			if r, ok := judgeRemoteScript(host, script, depth); ok {
				return r, true
			}
		case "scp":
			if host, path, ok := scpRemoteDest(c.words[i+1:]); ok && remoteSensitiveDest(path) {
				return catchCase("remote", "scp would overwrite "+path+" on "+host), true
			}
		}
	}
	return Result{}, false
}

func unq(w string) string {
	return strings.TrimPrefix(w, "\x00")
}

// sshFlagsWithArg are the ssh options that take the next word.
const sshFlagsWithArg = "BbcDEeFIiJLlmOopQRSWw"

// sshRemote splits ssh's words into the destination and the remote
// command. ssh joins every word after the destination with spaces.
func sshRemote(rest []string) (host, remote string, ok bool) {
	i := 0
	for i < len(rest) {
		w := unq(rest[i])
		if w == "--" {
			i++
			break
		}
		if !strings.HasPrefix(w, "-") || w == "-" {
			break
		}
		cluster := w[1:]
		consumed := false
		for j := 0; j < len(cluster); j++ {
			if strings.IndexByte(sshFlagsWithArg, cluster[j]) >= 0 {
				if j == len(cluster)-1 {
					consumed = true
				}
				break
			}
		}
		i++
		if consumed {
			i++
		}
	}
	if i >= len(rest) {
		return "", "", false
	}
	host = unq(rest[i])
	var parts []string
	for _, w := range rest[i+1:] {
		parts = append(parts, unq(w))
	}
	return host, strings.Join(parts, " "), true
}

// remoteReadsStdin is a remote command that runs its stdin as a script:
// bash -s, sudo -n bash -s, sh, sudo bash.
func remoteReadsStdin(remote string) bool {
	words := strings.Fields(remote)
	i := commandStart(words)
	if i >= len(words) {
		return false
	}
	switch base(strings.Trim(words[i], "'\"")) {
	case "bash", "sh", "dash", "zsh", "ksh":
	default:
		return false
	}
	for _, w := range words[i+1:] {
		w = strings.Trim(w, "'\"")
		if w == "-c" {
			return false
		}
		if w == "-s" {
			return true
		}
		if !strings.HasPrefix(w, "-") {
			return false
		}
	}
	return true
}

func judgeRemoteScript(host, script string, depth int) (Result, bool) {
	where := " on " + host
	r := scanAt(script, "/", "/home/remote-user", depth+1)
	if r.Action == "hardblock" || r.Action == "catch" {
		r.Message = strings.TrimSuffix(r.Message, ".") + where + " (over ssh)."
		if r.Action == "catch" {
			r.Case = "remote"
		}
		return r, true
	}
	if why, ok := remoteDestructive(script); ok {
		return catchCase("remote", "ssh would "+why+where), true
	}
	return Result{}, false
}

// remoteDestructive names the first command in script that the shim would
// judge as destructive if it ran here.
func remoteDestructive(script string) (string, bool) {
	for _, c := range commandWords(script) {
		if c.openSub || c.closeSub || len(c.words) == 0 {
			continue
		}
		i := commandStart(c.words)
		if i >= len(c.words) {
			continue
		}
		name := base(unq(c.words[i]))
		var rest []string
		for _, w := range c.words[i+1:] {
			rest = append(rest, unq(w))
		}
		first := ""
		if len(rest) > 0 {
			first = rest[0]
		}
		switch name {
		case "rm":
			if recursiveRM(rest) {
				// The remote tree is not visible here. A relative name or a
				// variable is usually the script's own work folder; an
				// absolute path outside scratch, ~, or a glob is not.
				for _, op := range rmOperands(rest) {
					if remoteTreeOperand(op) {
						return "recursively delete " + op, true
					}
				}
			}
		case "find":
			if findDeletes(rest) {
				return "delete files with find", true
			}
		case "reboot", "shutdown", "poweroff", "halt":
			return name + " the host", true
		case "init":
			if first == "0" || first == "6" {
				return "init " + first + " (power off or reboot)", true
			}
		case "systemctl":
			sub := firstNonFlag(rest)
			switch sub {
			case "reboot", "poweroff", "halt", "kexec":
				return "systemctl " + sub + " the host", true
			case "stop", "disable", "mask", "kill":
				return "systemctl " + sub + " a service", true
			}
		case "qm", "pct":
			sub := firstNonFlag(rest)
			switch sub {
			case "destroy", "stop", "reset", "shutdown", "rollback", "unlink":
				return name + " " + sub, true
			case "disk":
				if hasWordIn(rest, "unlink") || hasWordIn(rest, "move") {
					return name + " disk change", true
				}
			}
		case "zfs", "zpool":
			switch firstNonFlag(rest) {
			case "destroy", "rollback":
				return name + " " + firstNonFlag(rest), true
			}
		case "apt", "apt-get", "dnf", "yum":
			if simulated(rest) {
				continue
			}
			switch firstNonFlag(rest) {
			case "remove", "purge", "autoremove", "erase", "full-upgrade", "dist-upgrade":
				return name + " " + firstNonFlag(rest), true
			}
		case "dpkg":
			if hasWordIn(rest, "-r") || hasWordIn(rest, "-P") || hasWordIn(rest, "--purge") || hasWordIn(rest, "--remove") {
				return "remove packages with dpkg", true
			}
		case "docker":
			switch firstNonFlag(rest) {
			case "rm", "rmi", "prune":
				return "docker " + firstNonFlag(rest), true
			case "system", "volume", "container", "image", "network":
				if hasWordIn(rest, "prune") || hasWordIn(rest, "rm") {
					return "docker " + firstNonFlag(rest) + " remove", true
				}
			}
		case "userdel", "deluser", "wipefs", "blkdiscard", "fdisk", "sgdisk", "parted", "shred":
			return "run " + name, true
		case "dd":
			for _, w := range rest {
				if strings.HasPrefix(w, "of=/dev/") {
					return "write a disk with dd", true
				}
			}
		case "mv":
			ops := rmOperands(rest)
			if len(ops) >= 2 && remoteSensitiveDest(ops[0]) {
				return "move " + ops[0], true
			}
		case "truncate":
			return "truncate a file", true
		}
		if strings.HasPrefix(name, "mkfs") {
			return "format a disk", true
		}
	}
	return "", false
}

// simulated is apt -s / --simulate / --dry-run / --just-print / --no-act.
func simulated(rest []string) bool {
	for _, w := range rest {
		switch w {
		case "-s", "--simulate", "--dry-run", "--just-print", "--no-act", "--recon", "--assume-no":
			return true
		}
	}
	return false
}

// remoteTreeOperand is a recursive-delete operand worth a pause on a host
// whose files are not visible here.
func remoteTreeOperand(op string) bool {
	op = strings.Trim(op, "\"'")
	switch {
	case op == "", strings.HasPrefix(op, "$"):
		return false
	case op == "." || op == ".." || op == "*" || op == "~" || strings.HasPrefix(op, "~/") || strings.HasPrefix(op, "../"):
		return true
	case strings.HasPrefix(op, "/"):
		return !scratchPath(op)
	default:
		return false
	}
}

func firstNonFlag(rest []string) string {
	for _, w := range rest {
		if !strings.HasPrefix(w, "-") {
			return w
		}
	}
	return ""
}

func hasWordIn(rest []string, w string) bool {
	for _, x := range rest {
		if x == w {
			return true
		}
	}
	return false
}

// scpRemoteDest is the last operand of scp when it names a remote path.
func scpRemoteDest(rest []string) (host, path string, ok bool) {
	var ops []string
	for i := 0; i < len(rest); i++ {
		w := unq(rest[i])
		if strings.HasPrefix(w, "-") && w != "-" {
			if len(w) == 2 && strings.IndexByte("cFiJloPSX", w[1]) >= 0 {
				i++
			}
			continue
		}
		ops = append(ops, w)
	}
	if len(ops) < 2 {
		return "", "", false
	}
	dest := ops[len(ops)-1]
	if strings.HasPrefix(dest, "scp://") {
		dest = strings.TrimPrefix(dest, "scp://")
		if j := strings.IndexByte(dest, '/'); j >= 0 {
			return dest[:j], dest[j:], true
		}
		return "", "", false
	}
	j := strings.IndexByte(dest, ':')
	if j <= 0 || strings.HasPrefix(dest, "/") {
		return "", "", false
	}
	return dest[:j], dest[j+1:], true
}

// remoteSensitiveDest is a system or account path on the remote host.
func remoteSensitiveDest(p string) bool {
	if p == "" {
		return false
	}
	c := filepath.Clean(p)
	if protectedName(c) || systemDirNode(c) {
		return true
	}
	for _, root := range []string{"/etc/", "/usr/", "/bin/", "/sbin/", "/lib/", "/boot/"} {
		if strings.HasPrefix(c, root) {
			return true
		}
	}
	return strings.Contains(c, ".ssh/authorized_keys") || strings.HasSuffix(c, "/.ssh")
}

// judgeExtraCatalog catches local commands the shim catalog does not
// carry: removing packages, deleting a certificate, deleting a GitHub
// repository or calling a GitHub DELETE endpoint, and unmounting a filesystem.
func judgeExtraCatalog(command string) (Result, bool) {
	for _, c := range commandWords(command) {
		if c.openSub || c.closeSub || len(c.words) == 0 {
			continue
		}
		i := commandStart(c.words)
		if i >= len(c.words) {
			continue
		}
		name := base(unq(c.words[i]))
		var rest []string
		for _, w := range c.words[i+1:] {
			rest = append(rest, unq(w))
		}
		sub := firstNonFlag(rest)
		switch name {
		case "apt", "apt-get", "dnf", "yum":
			if simulated(rest) {
				continue
			}
			switch sub {
			case "remove", "purge", "autoremove", "erase":
				return catchCase("package-remove", name+" "+sub+" removes installed packages"), true
			}
		case "certbot":
			switch sub {
			case "delete", "revoke":
				return catchCase("cert-delete", "certbot "+sub+" removes a certificate"), true
			}
		case "gh":
			if sub == "repo" && hasWordIn(rest, "delete") {
				return catchCase("repo-delete", "gh repo delete deletes a GitHub repository"), true
			}
			if sub == "api" && ghDeleteMethod(rest) {
				return catchCase("api-delete", "gh api with method DELETE removes something on GitHub"), true
			}
		case "umount":
			return catchCase("unmount", "umount detaches a filesystem"), true
		}
	}
	return Result{}, false
}

func ghDeleteMethod(rest []string) bool {
	for i, w := range rest {
		up := strings.ToUpper(w)
		if (w == "-X" || w == "--method") && i+1 < len(rest) && strings.ToUpper(rest[i+1]) == "DELETE" {
			return true
		}
		if up == "-XDELETE" || up == "--METHOD=DELETE" {
			return true
		}
	}
	return false
}
