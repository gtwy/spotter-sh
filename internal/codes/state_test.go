// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package codes

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteStampIdempotentWhenUnwritable(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "spotter-sh")
	if err := os.WriteFile(exe, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteStamp(exe, state); err != nil {
		t.Fatal(err)
	}
	stamp := stampPath(exe)
	body, err := os.ReadFile(stamp)
	if err != nil || string(body) != state+"\n" {
		t.Fatalf("stamp %q %v", body, err)
	}
	if err := os.Chmod(stamp, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := WriteStamp(exe, state); err != nil {
		t.Fatalf("identical stamp on an unwritable file: %v", err)
	}
	if err := WriteStamp(exe, filepath.Join(dir, "other")); err == nil {
		t.Fatal("a changed stamp succeeded on an unwritable file")
	}
}

func TestWriteStampAcceptsExistingWithoutNewline(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "spotter-sh")
	if err := os.WriteFile(exe, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	stamp := stampPath(exe)
	if err := os.WriteFile(stamp, []byte(state), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := WriteStamp(exe, state); err != nil {
		t.Fatalf("semantically equal stamp: %v", err)
	}
}
