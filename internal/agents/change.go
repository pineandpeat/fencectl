package agents

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pineandpeat/fencectl/adapters/pi"
	"github.com/pineandpeat/fencectl/internal/fsutil"
)

const maxConfigSize = 8 << 20

type snapshot struct {
	exists bool
	mode   os.FileMode
	data   []byte
}

// Reject symlinks inside a configuration tree. Resolve the caller's base once
// so standard paths such as macOS /var/folders remain usable.
func checkConfigDirs(dir string) error {
	for ; dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("refusing non-directory or symlink in configuration path: %s", dir)
		}
	}
	return nil
}

func readSnapshot(path string) (snapshot, error) {
	if err := checkConfigDirs(filepath.Dir(path)); err != nil {
		return snapshot{}, err
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return snapshot{}, nil
	}
	if err != nil {
		return snapshot{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxConfigSize {
		return snapshot{}, fmt.Errorf("expected a regular configuration file up to 8 MiB: %s", path)
	}
	raw, err := fsutil.ReadRegular(path, maxConfigSize)
	return snapshot{true, info.Mode().Perm(), raw}, err
}

func (s snapshot) equal(other snapshot) bool {
	return s.exists == other.exists && s.mode == other.mode && bytes.Equal(s.data, other.data)
}

func (s snapshot) updated(data []byte) snapshot {
	if !s.exists {
		s.mode = 0600
	}
	s.exists = true
	s.data = data
	return s
}

type change struct {
	path          string
	before, after snapshot
}

func (c change) apply() error {
	now, err := readSnapshot(c.path)
	if err != nil {
		return err
	}
	if !now.equal(c.before) {
		return fmt.Errorf("%s changed during planning, please retry", c.path)
	}
	if !c.after.exists {
		return os.Remove(c.path)
	}
	return fsutil.AtomicWriteFile(c.path, c.after.data, c.after.mode)
}

type changeSet []change

func (set *changeSet) add(path string, before, after snapshot) {
	if !before.equal(after) {
		*set = append(*set, change{path, before, after})
	}
}

// Complete preflight before the first write. Roll back completed replacements
// on a later error, without overwriting concurrent user edits.
func (set changeSet) apply(dry bool) ([]string, error) {
	var files []string
	seen := map[string]bool{}
	for _, c := range set {
		if seen[c.path] {
			return nil, fmt.Errorf("two operations target %s", c.path)
		}
		files = append(files, c.path)
		seen[c.path] = true
	}
	if dry {
		return files, nil
	}
	for i, c := range set {
		if err := c.apply(); err != nil {
			for j := i - 1; j >= 0; j-- {
				prev := set[j]
				reverse := change{prev.path, prev.after, prev.before}
				if restore := reverse.apply(); restore != nil {
					err = errors.Join(err, fmt.Errorf("rollback incomplete for %s: %w", prev.path, restore))
				}
			}
			return nil, err
		}
	}
	return files, nil
}

func Install(target, projectDir string) ([]string, error) {
	return InstallWithOptions(target, projectDir, "", InstallOptions{})
}
func InstallGlobal(target, homeDir string) ([]string, error) {
	return InstallWithOptions(target, "", homeDir, InstallOptions{Global: true})
}
func InstallWithOptions(target, projectDir, homeDir string, opts InstallOptions) ([]string, error) {
	return update(target, projectDir, homeDir, opts, false)
}
func Uninstall(target, projectDir string, global bool, homeDir string) ([]string, error) {
	return UninstallWithOptions(target, projectDir, homeDir, InstallOptions{Global: global})
}
func UninstallWithOptions(target, projectDir, homeDir string, opts InstallOptions) ([]string, error) {
	return update(target, projectDir, homeDir, opts, true)
}

func update(target, projectDir, homeDir string, opts InstallOptions, remove bool) ([]string, error) {
	base := projectDir
	if opts.Global {
		base = homeDir
		if base == "" {
			var err error
			base, err = os.UserHomeDir()
			if err != nil {
				return nil, err
			}
		}
	}
	if base == "" {
		base = "."
	}
	root, err := filepath.Abs(base)
	if err != nil {
		return nil, err
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "agy" {
		target = "antigravity"
	}
	var set changeSet
	matched := false
	for _, s := range catalog {
		if s.project == "" || (target != "all" && target != s.id) {
			continue
		}
		matched = true
		path, err := s.path(root, opts.Global)
		if err != nil {
			return nil, err
		}
		if err := set.config(path, s, remove, opts.Shadow); err != nil {
			return nil, err
		}
		if opts.Global {
			legacy := map[string]string{"pi": ".pi/extensions/fencectl-guard.ts", "antigravity": ".gemini/antigravity/hooks.json"}[s.id]
			if legacy != "" {
				old := filepath.Join(root, legacy)
				if path != old {
					if err := set.legacy(old, s); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	git := target == "git-hook"
	if git && (opts.Global || opts.Shadow) {
		return nil, fmt.Errorf("git-hook supports project enforcement only, omit --global and --shadow")
	}
	if target == "all" && !opts.Global && !opts.Shadow {
		_, err := os.Lstat(filepath.Join(root, ".git"))
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		git = err == nil
	}
	if git {
		if err := set.gitHook(root, remove); err != nil {
			return nil, err
		}
		matched = true
	}
	if !matched {
		return nil, fmt.Errorf("unsupported installation target %q", target)
	}
	return set.apply(opts.DryRun)
}

// Migrate only exact v1.3.1 output from obsolete global paths.
func (set *changeSet) legacy(path string, s spec) error {
	current, err := readSnapshot(path)
	if err != nil || !current.exists {
		return err
	}
	if s.id == "pi" {
		if ownedPi(current.data) != "" {
			set.add(path, current, snapshot{})
		}
		return nil
	}
	next, _, err := s.modifyJSON(current.data, true, false)
	if err != nil {
		return fmt.Errorf("legacy config %s: %w", path, err)
	}
	set.add(path, current, current.updated(next))
	return nil
}

func (set *changeSet) config(path string, s spec, remove, shadow bool) error {
	current, err := readSnapshot(path)
	if err != nil {
		return err
	}
	if remove && !current.exists {
		return nil
	}
	if s.id == "pi" {
		if current.exists && ownedPi(current.data) == "" {
			return fmt.Errorf("refusing to change a user-managed Pi extension: %s", path)
		}
		var after snapshot
		if !remove {
			after = current.updated([]byte(pi.Render(shadow)))
		}
		set.add(path, current, after)
		return nil
	}
	if current.exists && len(current.data) == 0 {
		return fmt.Errorf("refusing to replace empty configuration: %s", path)
	}
	data, _, err := s.modifyJSON(current.data, remove, shadow)
	if err != nil {
		return fmt.Errorf("edit %s: %w", path, err)
	}
	set.add(path, current, current.updated(data))
	return nil
}
