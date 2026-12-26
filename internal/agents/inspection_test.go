package agents

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func profiles(t *testing.T) (string, string) {
	t.Helper()
	real := func() string {
		p, e := filepath.EvalSymlinks(t.TempDir())
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	home, project := real(), real()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, k := range []string{"CODEX_HOME", "CLAUDE_CONFIG_DIR", "PI_CODING_AGENT_DIR"} {
		t.Setenv(k, "")
	}
	t.Chdir(project)
	return home, project
}
func putProfile(t *testing.T, root, name, content string) string {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func inspectClient(t *testing.T, home, project, name string) AgentInfo {
	t.Helper()
	for _, info := range DetectAll(home, project) {
		if info.ID == name {
			return info
		}
	}
	t.Fatal("unknown client")
	return AgentInfo{}
}

func TestDeepProfileAccountingAndPartialInspection(t *testing.T) {
	home, project := profiles(t)
	t.Setenv("CODEX_HOME", filepath.Join(home, "relocated"))
	t.Setenv("PATH", filepath.Join(home, "bin"))
	bin := "codex"
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	file := putProfile(t, home, "bin/"+bin, "")
	if err := os.Chmod(file, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallGlobal("pi", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallGlobal("codex", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallWithOptions("pi", "", "", InstallOptions{Shadow: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallWithOptions("codex", "", "", InstallOptions{Shadow: true}); err != nil {
		t.Fatal(err)
	}
	putProfile(t, home, "relocated/config.toml", "# local\nmodel = 'lab'\n[features]\nhooks = true # ok\n")
	putProfile(t, home, ".pi/agent/extensions/skip.txt", "ignored")
	putProfile(t, home, ".pi/agent/extensions/example.ts", "// sample")
	putProfile(t, home, ".pi/agent/extensions/folder/item.js", "ignored")
	rep := RunDeepAudit("", "", nil)
	if rep.Coverage != "complete" || rep.ConfigsAudited != 4 || rep.ProtectedCount != 0 || rep.DetectedCount != 1 || rep.ConfiguredCount != 2 || rep.Grade != "A" {
		t.Fatalf("bad counts %s audited=%d detected=%d configured=%d grade=%s", rep.Coverage, rep.ConfigsAudited, rep.DetectedCount, rep.ConfiguredCount, rep.Grade)
	}
	for _, id := range []string{"pi", "codex"} {
		info := inspectClient(t, home, project, id)
		if info.Scope != "both" || info.Mode != "mixed" || info.Verified || info.Protected || info.Trusted != "requires-trust" {
			t.Errorf("incorrect scope %+v", info)
		}
	}
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		putProfile(t, home, ".pi/agent/extensions/"+name+".js", "// Text fixture only, child_process and http.")
	}
	if rep := RunDeepAudit(home, project, nil); rep.Score != 0 || rep.Grade != "F" || len(rep.Findings) < 6 {
		t.Fatal("missing findings or negative score")
	}
	putProfile(t, home, ".claude/settings.json", "{invalid")
	putProfile(t, home, ".grok/config.toml/dir", "")
	t.Setenv("CODEX_HOME", "relative")
	rep = RunDeepAudit(home, project, nil)
	if rep.Coverage != "incomplete" || rep.Grade != "unrated" || len(rep.Skipped) < 4 {
		t.Fatalf("incomplete profile received score %+v", rep.Skipped)
	}
	if i := inspectClient(t, home, project, "codex"); i.Status != "misconfigured" || i.Configured {
		t.Fatal("relative profile accepted")
	}
	for score, want := range map[int]string{90: "A", 89: "B", 79: "C", 64: "D", 49: "F"} {
		if scoreToGrade(score) != want {
			t.Error("grade boundary")
		}
	}
}

func TestDoctorAccountsForLocalDisableAndUnreadableFeatureConfig(t *testing.T) {
	home, project := profiles(t)
	for _, id := range []string{"claude", "codex"} {
		if _, err := InstallGlobal(id, home); err != nil {
			t.Fatal(err)
		}
	}
	userPath := putProfile(t, project, ".claude/settings.local.json", `{"disableAllHooks":true}`)
	if info := inspectClient(t, home, project, "claude"); info.Configured || info.Status != "misconfigured" {
		t.Error("Claude local disable ignored")
	}
	if err := os.Remove(userPath); err != nil {
		t.Fatal(err)
	}
	putProfile(t, home, ".claude/settings.json", `{"disableAllHooks":true}`)
	putProfile(t, project, ".claude/settings.json", `{"disableAllHooks":false}`)
	if _, e := Install("claude", project); e != nil {
		t.Fatal(e)
	}
	if info := inspectClient(t, home, project, "claude"); !info.Configured || info.Protected {
		t.Error("explicit project setting or verification state ignored")
	}
	putProfile(t, project, ".codex/config.toml", "features.hooks = false # disabled\n")
	if i := inspectClient(t, home, project, "codex"); i.Configured || i.Trusted != "disabled" {
		t.Error("dotted feature setting ignored")
	}
	if err := os.Remove(filepath.Join(project, ".codex", "config.toml")); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"[features\n", "features.hooks='false'\n"} {
		putProfile(t, project, ".codex/config.toml", invalid)
		if i := inspectClient(t, home, project, "codex"); i.Configured || i.Status != "misconfigured" {
			t.Error("invalid TOML ignored")
		}
	}
	if err := os.Remove(filepath.Join(project, ".codex", "config.toml")); err != nil {
		t.Fatal(err)
	}
	putProfile(t, project, ".claude/settings.local.json", "{\"disableAllHooks\":0}")
	if i := inspectClient(t, home, project, "claude"); i.Configured {
		t.Error("ill-typed disable flag ignored")
	}
	putProfile(t, project, ".codex/config.toml/child", "")
	if i := inspectClient(t, home, project, "codex"); i.Configured || i.Status != "misconfigured" {
		t.Error("unreadable config treated as active")
	}
}

func TestInstallerRefusesUnrecognizedContentBeforeAnyWrite(t *testing.T) {
	for _, tc := range []struct{ target, path, raw string }{
		{"all", ".pi/extensions/fencectl-guard.ts", "// custom"},
		{"all", ".cursor/hooks.json", `{"version":2}`},
		{"claude", ".claude/settings.json", ""},
		{"claude", ".claude/settings.json", `{"hooks":true}`},
		{"claude", ".claude/settings.json", `{"hooks":{"PreToolUse":"other"}}`},
		{"claude", ".claude/settings.json", `{"hooks":{"PreToolUse":[1]}}`},
		{"claude", ".claude/settings.json", `{"hooks":{"PreToolUse":[{"hooks":{}}]}}`},
		{"claude", ".claude/settings.json", `{"hooks":{"PreToolUse":[{"hooks":[1]}]}}`},
		{"claude", ".claude/settings.json", `{"hooks":{"PreToolUse":[{"hooks":[{"command":"fencectl hook claude","type":"command","timeout":9}]}]}}`},
		{"claude", ".claude/settings.json", `{"hooks":{"PreToolUse":[{"extra":true,"matcher":"Bash","hooks":[{"command":"fencectl hook claude","type":"command"}]}]}}`},
		{"cursor", ".cursor/hooks.json", `{"version":1,"hooks":{"preToolUse":[{"command":"fencectl hook cursor","failClosed":false}]}}`},
		{"agy", ".agents/hooks.json", `{"fencectl":{"enabled":false}}`},
		{"codex", ".codex/hooks.json", `{"hooks":{"BeforeTool":false}}`},
	} {
		p := t.TempDir()
		path := putProfile(t, p, tc.path, tc.raw)
		if _, e := Install(tc.target, p); e == nil {
			t.Errorf("unexpected overwrite %s", tc.path)
		}
		b, e := os.ReadFile(path)
		if e != nil || string(b) != tc.raw {
			t.Error("changed file")
		}
		if tc.target == "all" {
			if _, e := os.Stat(filepath.Join(p, ".claude", "settings.json")); !os.IsNotExist(e) {
				t.Error("partial install")
			}
		}
	}
}

func TestLegacyGlobalProfileAndEmptyUninstall(t *testing.T) {
	home, project := profiles(t)
	if files, err := Uninstall("all", project, false, home); err != nil || len(files) != 0 {
		t.Fatal("nonempty uninstall")
	}
	old := putProfile(t, home, ".gemini/antigravity/hooks.json", `{"user":1,"hooks":{"BeforeTool":[{"hooks":[{"command":"fencectl hook antigravity","type":"command"}]}]}}`)
	if files, err := InstallGlobal("agy", home); err != nil || len(files) != 2 {
		t.Fatalf("legacy migration %v %v", files, err)
	}
	b, e := os.ReadFile(old)
	if e != nil || !strings.Contains(string(b), "user") || strings.Contains(string(b), "BeforeTool") {
		t.Fatal("incorrect migration")
	}
	putProfile(t, home, ".gemini/antigravity/hooks.json", "{")
	if _, err := Uninstall("agy", project, true, home); err == nil {
		t.Fatal("bad legacy file silently changed")
	}
	putProfile(t, project, ".claude/settings.json", `{"hooks":{"PreToolUse":[{"other":123}]}}`)
	if _, e := Install("claude", project); e != nil {
		t.Fatal(e)
	}
	if i := inspectClient(t, project, project, "claude"); i.Scope != "project" {
		t.Fatal("double-counted same path")
	}
}

func TestGitHookPreservesCustomAndInconsistentStates(t *testing.T) {
	_, p := profiles(t)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_COUNT", "0")
	git := func(args ...string) {
		t.Helper()
		if e := exec.Command("git", args...).Run(); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := Install("git-hook", p); e == nil {
		t.Error("missing Git repo")
	}
	other := t.TempDir()
	putProfile(t, other, ".git", "worktree")
	if _, e := Install("git-hook", other); e == nil {
		t.Error("linked hooks modified")
	}
	git("init", "-q")
	git("config", "core.hooksPath", "custom")
	if _, e := Install("git-hook", p); e == nil {
		t.Error("custom path ignored")
	}
	git("config", "--unset", "core.hooksPath")
	original := putProfile(t, p, ".git/hooks/pre-commit", "user")
	if files, e := Uninstall("git-hook", p, false, ""); e != nil || len(files) != 0 {
		t.Error("removed an unmanaged hook")
	}
	putProfile(t, p, ".git/hooks/pre-commit"+gitHookBackupSuffix, "user backup")
	if _, e := Install("git-hook", p); e == nil {
		t.Error("conflicting backup ignored")
	}
	if b, e := os.ReadFile(original); e != nil || string(b) != "user" {
		t.Fatal("lost user hook")
	}
	putProfile(t, p, ".git/hooks/pre-commit", gitHookManagedMarker+"\n# edited\n")
	if _, e := Uninstall("git-hook", p, false, ""); e == nil {
		t.Error("modified managed content removed")
	}
}
