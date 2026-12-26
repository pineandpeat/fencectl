package agents

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRollbackRestoresEarlierFileWithoutClobberingConcurrentEdit(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, b := filepath.Join(root, "a"), filepath.Join(root, "b")
	var set changeSet
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("before"), 0600); err != nil {
			t.Fatal(err)
		}
		initial, err := readSnapshot(p)
		if err != nil {
			t.Fatal(err)
		}
		set.add(p, initial, initial.updated([]byte("after")))
	}
	if err := os.WriteFile(b, []byte("edited"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := set.apply(false); err == nil {
		t.Fatal("missed an interleaved edit")
	}
	for path, want := range map[string]string{a: "before", b: "edited"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Errorf("lost user bytes at %s", path)
		}
	}
	if _, err := (changeSet{set[0], set[0]}).apply(true); err == nil {
		t.Fatal("duplicate target accepted")
	}
}

func TestConfigPathsAndLegacyPi(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(home, ".pi", "extensions", "fencectl-guard.ts")
	if err := os.MkdirAll(filepath.Dir(old), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte(legacyPiExtension), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PI_CODING_AGENT_DIR", filepath.Join(home, "custom"))
	files, err := InstallGlobal("pi", home)
	if err != nil || len(files) != 2 {
		t.Fatalf("migration %v %v", files, err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("owned legacy guard not migrated")
	}
	path := filepath.Join(home, "custom", "extensions", "fencectl-guard.ts")
	current, err := os.ReadFile(path)
	if err != nil || ownedPi(current) != "enforce" {
		t.Fatal("wrong Pi mode")
	}
	if _, err := InstallWithOptions("pi", "", home, InstallOptions{Global: true, Shadow: true}); err != nil {
		t.Fatal(err)
	}
	current, err = os.ReadFile(path)
	if err != nil || ownedPi(current) != "shadow" || !bytes.Contains(current, []byte("--shadow")) {
		t.Fatal("wrong shadow mode")
	}
	if _, err := Uninstall("pi", "", true, home); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODEX_HOME", "relative")
	if _, err := InstallGlobal("codex", home); err == nil {
		t.Fatal("ambiguous relative path")
	}
	t.Setenv("CODEX_HOME", "")
	if _, err := InstallGlobal("git-hook", home); err == nil {
		t.Fatal("global Git must fail")
	}
	if _, err := InstallWithOptions("git-hook", home, "", InstallOptions{Shadow: true}); err == nil {
		t.Fatal("Git shadow must fail")
	}
}

func TestAmbiguityAndSiblingPreservation(t *testing.T) {
	for _, raw := range []string{`null`, `{"a":1,"a":2}`, `[1]`, `{}{}`, `{"a":[nil]}`, strings.Repeat("[", 131) + strings.Repeat("]", 131)} {
		if _, err := readObject([]byte(raw)); err == nil {
			t.Errorf("accepted ambiguous JSON %q", raw)
		}
	}
	project, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(project, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	input := `{"big":9223372036854775809,"hooks":{"PreToolUse":[{"matcher":"Read","hooks":[{"type":"command","command":"fencectl hook claude"},{"type":"command","command":"run-format"}]}]}}`
	if err := os.WriteFile(file, []byte(input), 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := Install("claude", project); err != nil {
		t.Fatal(err)
	}
	if _, err := Uninstall("claude", project, false, ""); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte("run-format")) || !bytes.Contains(raw, []byte("9223372036854775809")) || bytes.Contains(raw, []byte("fencectl")) {
		t.Fatal("sibling or large number lost")
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(file)
		if err != nil || st.Mode().Perm() != 0640 {
			t.Fatal("mode lost")
		}
	}
}

func TestDoctorDoesNotCountUnrelatedFiles(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()
	t.Setenv("PATH", t.TempDir())
	t.Setenv("CODEX_HOME", "")
	if err := os.WriteFile(filepath.Join(project, "AGENTS.md"), []byte("fencectl"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, info := range DetectAll(home, project) {
		if info.Installed || info.Protected || info.Configured || info.Verified {
			t.Fatalf("overstated status: %+v", info)
		}
	}
}

func TestDistributionMatchesInstaller(t *testing.T) {
	data, err := os.ReadFile("../../adapters/pi/fencectl-guard.ts")
	if err != nil || string(data) != PiExtensionTemplate {
		t.Error("Pi distribution differs from installer")
	}
	data, err = os.ReadFile("../../plugins/fencectl-guard/hooks/hooks.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range catalog {
		if s.id == "claude" {
			_, state, err := s.modifyJSON(data, true, false)
			if err != nil || state.count != 1 || state.invalid || state.mode != "enforce" {
				t.Fatalf("Claude plugin differs from installation %v %+v", err, state)
			}
		}
	}
}
