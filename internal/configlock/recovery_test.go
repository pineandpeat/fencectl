package configlock

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotCannotReplacePriorLockWithPartialData(t *testing.T) {
	dir := t.TempDir()
	tracked := filepath.Join(dir, "AGENTS.md")
	if err := os.WriteFile(tracked, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Snapshot(tracked); err == nil {
		t.Error("accepted a file as a root")
	}
	lock := filepath.Join(dir, DefaultLockFile)
	lf, err := Snapshot(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := Write(lock, lf); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tracked, filepath.Join(dir, "GEMINI.md")); err != nil {
		t.Skip(err)
	}
	if _, err := Snapshot(dir); err == nil {
		t.Error("accepted a linked configuration")
	}
	if _, err := Verify(dir, lock); err == nil {
		t.Error("verified an incomplete snapshot")
	}
	after, err := os.ReadFile(lock)
	if err != nil || string(before) != string(after) {
		t.Error("verification rewrote lock")
	}
}
