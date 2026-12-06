// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package precheck

import (
	"regexp"
	"strings"
)

// RemoteDestructive names a destructive command in a POSIX script that runs
// on another host (such as AWS SSM AWS-RunShellScript or another remote-exec tool).
func RemoteDestructive(script string) (string, bool) {
	return remoteDestructive(script)
}

type winRule struct {
	re  *regexp.Regexp
	why string
}

// Windows cmd and PowerShell text sent to a remote server or endpoint.
// The match is on words, case-insensitive. Temp folders are ordinary.
var winRules = []winRule{
	{regexp.MustCompile(`(?i)\b(remove-item|ri|rm|del|erase)\b[^\n;|]*\s-(recurse|r)\b`), "recursively delete files"},
	{regexp.MustCompile(`(?i)\b(rd|rmdir)\b[^\n;|&]*\s/s\b`), "recursively delete a folder"},
	{regexp.MustCompile(`(?i)\bdel\b[^\n;|&]*\s/s\b`), "delete files in every subfolder"},
	{regexp.MustCompile(`(?i)\b(format-volume|clear-disk|initialize-disk|remove-partition)\b`), "erase a disk"},
	{regexp.MustCompile(`(?i)(^|[\s;&|])(diskpart|format)(\.exe)?\s+[a-z]:`), "format a drive"},
	{regexp.MustCompile(`(?i)\b(stop-computer|restart-computer)\b`), "shut down or restart the computer"},
	{regexp.MustCompile(`(?i)\bshutdown(\.exe)?\s+[/-][srpgh]\b`), "shut down or restart the computer"},
	{regexp.MustCompile(`(?i)\b(remove-localuser|remove-aduser|remove-adcomputer|disable-adaccount|disable-localuser)\b`), "remove or disable an account"},
	{regexp.MustCompile(`(?i)\bnet\s+user\s+\S+\s+/del(ete)?\b`), "delete a user account"},
	{regexp.MustCompile(`(?i)\bnet\s+localgroup\s+administrators\s+\S+\s+/add\b`), "add a local administrator"},
	{regexp.MustCompile(`(?i)\bsc(\.exe)?\s+(delete|stop)\b`), "stop or delete a service"},
	{regexp.MustCompile(`(?i)\bsc(\.exe)?\s+config\b[^\n]*start=\s*disabled`), "disable a service"},
	{regexp.MustCompile(`(?i)\b(stop-service|remove-service)\b`), "stop or remove a service"},
	{regexp.MustCompile(`(?i)\bset-service\b[^\n]*-startuptype\s+disabled`), "disable a service"},
	{regexp.MustCompile(`(?i)\b(uninstall-package|uninstall-windowsfeature|remove-windowsfeature|remove-appxpackage)\b`), "uninstall software"},
	{regexp.MustCompile(`(?i)\bmsiexec(\.exe)?\b[^\n]*\s/x\b`), "uninstall software"},
	{regexp.MustCompile(`(?i)\bwmic\b[^\n]*\b(uninstall|delete)\b`), "uninstall or delete with wmic"},
	{regexp.MustCompile(`(?i)\breg(\.exe)?\s+delete\b`), "delete registry keys"},
	{regexp.MustCompile(`(?i)\bremove-item(property)?\b[^\n]*\b(hklm|hkcu|registry)::?`), "delete registry keys"},
	{regexp.MustCompile(`(?i)\b(vssadmin|wbadmin)(\.exe)?\s+delete\b`), "delete backups or shadow copies"},
	{regexp.MustCompile(`(?i)\bbcdedit\b`), "change the boot configuration"},
	{regexp.MustCompile(`(?i)\b(clear-eventlog|wevtutil(\.exe)?\s+cl)\b`), "clear event logs"},
	{regexp.MustCompile(`(?i)\b(cipher(\.exe)?\s+/w|sdelete)\b`), "wipe free space or files"},
	{regexp.MustCompile(`(?i)\bset-mppreference\b[^\n]*-disable`), "turn off Defender protection"},
	{regexp.MustCompile(`(?i)\bnetsh\s+advfirewall\s+set\b[^\n]*state\s+off`), "turn off the firewall"},
}

var winTemp = regexp.MustCompile(`(?i)(\$env:temp|%temp%|\\temp\\|\\windows\\temp|appdata\\local\\temp)`)

// ScanWindows judges Windows cmd or PowerShell text. It is log-only: no
// caller pauses on it.
func ScanWindows(text string) Result {
	if strings.TrimSpace(text) == "" {
		return Result{Action: "allow"}
	}
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == ';' }) {
		for _, rule := range winRules {
			if rule.re.MatchString(line) {
				if strings.Contains(rule.why, "delete files") || strings.Contains(rule.why, "folder") {
					if winTemp.MatchString(line) {
						continue
					}
				}
				return catchCase("windows", "would "+rule.why)
			}
		}
	}
	return Result{Action: "allow"}
}
