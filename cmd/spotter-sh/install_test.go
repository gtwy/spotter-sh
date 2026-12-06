// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPublishSystemKeyIsReadable(t *testing.T) {
	// publishSystemKey adds the spotter-sh system group with groupadd when
	// the group is missing. An empty PATH keeps that command out of reach,
	// so this test can never change the host. The modes below do not need
	// the group.
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := publishSystemKey(dir, ""); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSetgid == 0 || st.Mode().Perm() != 0o770 {
		t.Fatalf("dir mode %o", st.Mode())
	}
	if st.Mode().Perm()&0o007 != 0 {
		t.Fatalf("state is writable by others: %o", st.Mode())
	}
	kst, err := os.Stat(key)
	if err != nil {
		t.Fatal(err)
	}
	if kst.Mode().Perm() != 0o640 || kst.Mode().Perm()&0o007 != 0 {
		t.Fatalf("key mode %o", kst.Mode().Perm())
	}
	buf, err := os.ReadFile(key)
	if err != nil || string(buf) != "0123456789abcdef" {
		t.Fatalf("owner cannot read key: %v", err)
	}
}

func TestLinkShimsRefresh(t *testing.T) {
	bin := t.TempDir()
	shims := t.TempDir()
	for _, n := range []string{"rm", "psql", "aws"} {
		if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", shims+string(os.PathListSeparator)+bin)
	exe := filepath.Join(t.TempDir(), "spotter-sh")
	if err := os.WriteFile(exe, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	// a stale shim for a command that is gone, and an unrelated link
	_ = os.Symlink(exe, filepath.Join(shims, "mariadb"))
	_ = os.Symlink("/bin/true", filepath.Join(shims, "other"))
	if miss := missingShims(shims); len(miss) != 3 {
		t.Fatalf("missing before %v", miss)
	}
	linked, pruned, err := linkShims(shims, exe, true)
	if err != nil || linked != 3 || pruned != 1 {
		t.Fatalf("linked %d pruned %d err %v", linked, pruned, err)
	}
	if miss := missingShims(shims); len(miss) != 0 {
		t.Fatalf("missing after %v", miss)
	}
	if _, err := os.Lstat(filepath.Join(shims, "other")); err != nil {
		t.Fatal("a link that is not a spotter shim was removed")
	}
	if _, err := os.Lstat(filepath.Join(shims, "mariadb")); err == nil {
		t.Fatal("stale shim kept")
	}
}
