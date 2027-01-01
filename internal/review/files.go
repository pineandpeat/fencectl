package review

import (
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type snapshot struct {
	name, text   string
	info, parent os.FileInfo
}

// Only open project-relative ordinary files. Reject links at each level,
// even links that os.Root could safely resolve back into the project.
func read(root *os.Root, name string) (snapshot, error) {
	dir := "."
	for part := range strings.SplitSeq(filepath.ToSlash(name), "/") {
		dir = filepath.Join(dir, part)
		info, err := root.Lstat(dir)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || (dir != name && !info.IsDir()) {
			return snapshot{}, ErrPath
		}
	}
	parent, err := root.Stat(filepath.Dir(name))
	if err != nil {
		return snapshot{}, ErrPath
	}
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0200 == 0 ||
		(runtime.GOOS != "windows" && info.Mode()&(0111|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0) {
		return snapshot{}, ErrPath
	}
	if info.Size() > maxFile {
		return snapshot{}, ErrSize
	}
	f, err := root.Open(name)
	if err != nil {
		return snapshot{}, ErrPath
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !same(info, current) || !singleLink(f, current) {
		return snapshot{}, ErrPath
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || int64(len(data)) != info.Size() {
		return snapshot{}, ErrStale
	}
	return snapshot{name, string(data), info, parent}, nil
}

func same(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func (s snapshot) matches(other snapshot) bool {
	return os.SameFile(s.parent, other.parent) && same(s.info, other.info) && s.text == other.text
}

// Pin the destination directory. Prepare the replacement privately after
// consent and recheck both inputs before the one same-directory rename.
func (p *Plan) replace() error {
	dir, err := os.OpenRoot(filepath.Dir(p.target.name))
	if err != nil {
		return ErrStale
	}
	defer dir.Close()
	if st, err := dir.Stat("."); err != nil || !os.SameFile(st, p.target.parent) {
		return ErrStale
	}
	tmp := ".fencectl-review-" + rand.Text() + ".tmp"
	f, err := dir.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrWrite
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return ErrWrite
	}
	defer func() {
		_ = f.Close()
		if now, err := dir.Lstat(tmp); err == nil && os.SameFile(st, now) {
			_ = dir.Remove(tmp)
		}
	}()
	if _, err := f.WriteString(p.draft.text); err != nil || f.Sync() != nil {
		return ErrWrite
	}
	if !p.current() {
		return ErrStale
	}
	if err := f.Chmod(p.target.info.Mode().Perm()); err != nil || f.Close() != nil {
		return ErrWrite
	}
	// Reopen through the pinned directory and check identity and bytes.
	// The last write timestamp can change on close on Windows.
	staged, err := read(dir, tmp)
	if err != nil || !os.SameFile(st, staged.info) || staged.text != p.draft.text {
		return ErrStale
	}
	name := filepath.Base(p.target.name)
	if current, err := dir.Lstat(name); err != nil || !same(p.target.info, current) {
		return ErrStale
	}
	if err := dir.Rename(tmp, name); err != nil {
		return ErrWrite
	}
	return nil
}
