package configlock

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
)

// VerifyStaged checks the bytes Git will commit. The index can differ from
// the working tree when a developer stages selected changes.
func VerifyStaged(root, lockPath string) (*VerifyReport, error) {
	if lockPath != DefaultLockFile {
		return nil, fmt.Errorf("--staged requires the standard lock file at the repository root")
	}
	git := func(args ...string) ([]byte, error) {
		return exec.Command("git", append([]string{"-C", root}, args...)...).Output()
	}
	prefix, err := git("rev-parse", "--show-prefix")
	if err != nil || len(bytes.TrimSpace(prefix)) > 0 {
		return nil, fmt.Errorf("run --staged at the Git repository root")
	}
	listing, err := git("ls-files", "--stage", "-z")
	if err != nil {
		return nil, fmt.Errorf("read index: %w", err)
	}
	var expected *Lockfile
	var entries []Entry
	for _, line := range bytes.Split(listing, []byte{0}) {
		if len(line) == 0 {
			continue
		}
		meta, path, ok := strings.Cut(string(line), "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 || fields[2] != "0" {
			return nil, fmt.Errorf("invalid or unmerged index entry")
		}
		if path != lockPath && (!isTrackedAIFile(path) || ignoredIndexPath(path)) {
			continue
		}
		if fields[0] != "100644" && fields[0] != "100755" {
			return nil, fmt.Errorf("non-regular staged file %q", path)
		}
		content, err := git("cat-file", "blob", fields[1])
		if err != nil {
			return nil, fmt.Errorf("read staged file %q: %w", path, err)
		}
		if path == lockPath {
			expected, err = parseLockfile(content, path)
			if err != nil {
				return nil, err
			}
			continue
		}
		hash := sha256.Sum256(content)
		entries = append(entries, Entry{Path: path, SHA256: hex.EncodeToString(hash[:]), Size: int64(len(content))})
	}
	if expected == nil {
		return nil, fmt.Errorf("missing %s in the index, stage the reviewed lock file", lockPath)
	}
	return compare(root, lockPath, expected, &Lockfile{Entries: entries}), nil
}

func ignoredIndexPath(path string) bool {
	fields := strings.Split(path, "/")
	for _, p := range fields[:len(fields)-1] {
		if ignoredDir(p) {
			return true
		}
	}
	return false
}

func ignoredDir(name string) bool {
	switch name {
	case ".git", "node_modules", "vendor", "dist", "build", ".next", "target":
		return true
	}
	return false
}
