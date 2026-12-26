package fsutil

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestBoundedFilesAndExclusiveCreation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if _, err := ReadRegular(path, 4); !os.IsNotExist(err) {
		t.Error("missing file was not distinguished")
	}
	if err := WriteNew(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteNew(path, []byte("changed"), 0600); !os.IsExist(err) {
		t.Errorf("second write: %v", err)
	}
	if data, err := ReadRegular(path, 4); err != nil || string(data) != "keep" {
		t.Errorf("lost file %q, %v", data, err)
	}
	for _, name := range []string{dir, path} {
		if _, err := ReadRegular(name, 3); err == nil {
			t.Error("accepted directory or too much input")
		}
	}
	alias := filepath.Join(dir, "link")
	if err := os.Symlink(path, alias); err != nil {
		t.Skip(err)
	}
	if _, err := ReadRegular(alias, 8); err == nil {
		t.Error("followed link")
	}
	if err := WriteNew(alias, nil, 0600); !os.IsExist(err) {
		t.Error("replaced symlink")
	}
}

func TestAtomicFailureCleanupAndLockRelease(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "target")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := AtomicWriteFile(path, []byte("replacement"), 0600); err == nil {
		t.Fatal("replaced directory")
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || !files[0].IsDir() {
		t.Fatalf("temporary entry left behind: %v, %v", files, err)
	}
	file := filepath.Join(path, "file")
	if err := AtomicWriteFile(file, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	impossible := filepath.Join(file, "subfile")
	if err := AtomicWriteFile(impossible, nil, 0600); err == nil {
		t.Fatal("expected parent error")
	}
	if unlock, err := LockFile(impossible); err == nil {
		unlock()
		t.Fatal("locked file inside a file")
	}
	if err := os.Mkdir(file+".lock", 0700); err != nil {
		t.Fatal(err)
	}
	if unlock, err := LockFile(file); err == nil {
		unlock()
		t.Fatal("accepted directory as lockfile")
	}
	if err := os.Remove(file + ".lock"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		unlock, err := LockFile(file)
		if err != nil {
			t.Fatal(err)
		}
		unlock()
	}
	data, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(data, []byte("keep")) {
		t.Errorf("changed user file: %v", err)
	}
}
