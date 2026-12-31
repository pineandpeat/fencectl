package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/pineandpeat/fencectl/internal/agents"
	"github.com/pineandpeat/fencectl/internal/fsutil"
	"github.com/pineandpeat/fencectl/internal/hook"
	"github.com/pineandpeat/fencectl/internal/policy"
)

func runInstall(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl install <claude|codex|gemini|antigravity|cursor|pi|git-hook|all> [--dir path] [--global] [--shadow] [--dry-run]")
		return 2
	}
	target := args[0]
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	dir := fs.String("dir", ".", "target project directory")
	global := fs.Bool("global", false, "install hooks globally into user home (~/.claude, ~/.codex, ~/.gemini, ~/.cursor, ~/.pi)")
	shadow := fs.Bool("shadow", false, "install hooks in observe-only --shadow mode (audit to ledger without blocking)")
	dry := fs.Bool("dry-run", false, "validate and list affected files without writing")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return 2
	}

	written, err := agents.InstallWithOptions(target, *dir, "", agents.InstallOptions{
		Global: *global,
		Shadow: *shadow, DryRun: *dry,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "install error: %v\n", err)
		return 1
	}
	scope := "project"
	if *global {
		scope = "global (~)"
	}
	modeNote := "enforce"
	if *shadow {
		modeNote = "shadow (observe-only)"
	}
	verb := "Installed"
	if *dry {
		verb = "Planned"
	}
	fmt.Printf("%s fencectl hooks (%s, mode=%s) for %q:\n", verb, scope, modeNote, target)
	if *shadow && target == "all" {
		fmt.Println("Git enforcement skipped in shadow mode. Existing Git hooks are unchanged.")
	}
	for _, f := range written {
		fmt.Printf("  + %s\n", f)
	}
	if !*global && (strings.EqualFold(target, "pi") || strings.EqualFold(target, "all")) {
		fmt.Println("Review project trust in Pi before relying on the extension. A non-interactive client may skip it.")
	}
	if strings.EqualFold(target, "codex") || strings.EqualFold(target, "all") {
		fmt.Println("Note (Codex CLI): review and trust your PreToolUse hooks inside Codex via `/hooks` before relying on runtime enforcement.")
	}
	return 0
}

func runUninstall(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl uninstall <claude|codex|gemini|antigravity|cursor|pi|git-hook|all> [--dir path] [--global] [--dry-run]")
		return 2
	}
	target := args[0]
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	dir := fs.String("dir", ".", "target project directory")
	global := fs.Bool("global", false, "remove hooks from user home (~/.claude, ~/.codex, ~/.gemini, ~/.cursor, ~/.pi)")
	dry := fs.Bool("dry-run", false, "validate and list affected files without writing")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return 2
	}

	modified, err := agents.UninstallWithOptions(target, *dir, "", agents.InstallOptions{Global: *global, DryRun: *dry})
	if err != nil {
		fmt.Fprintf(os.Stderr, "uninstall error: %v\n", err)
		return 1
	}
	if len(modified) == 0 {
		fmt.Printf("No fencectl hooks found for %q.\n", target)
		return 0
	}
	if *dry {
		fmt.Printf("Planned removal for %q:\n", target)
	} else {
		fmt.Printf("Removed fencectl hooks for %q:\n", target)
	}
	for _, f := range modified {
		fmt.Printf("  - %s\n", f)
	}
	return 0
}

func runDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	dir := fs.String("dir", ".", "workspace directory to check")
	live := fs.String("live", "", "pair two tool calls from one claude, codex or pi session in the current project")
	readonly := fs.Bool("readonly", false, "with --live, check an existing readonly policy using a read and a refused write")
	deep := fs.Bool("deep", false, "inspect selected user configuration files and report a heuristic score only when coverage is complete")
	verifyHooks := fs.Bool("verify", false, "run in-process protocol examples only for Claude Code and Codex CLI (PreToolUse Bash + apply_patch)")
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	if info, err := os.Stat(*dir); err != nil || !info.IsDir() {
		fmt.Fprintln(os.Stderr, "doctor requires an existing workspace directory")
		return 2
	}
	if *readonly && *live == "" {
		fmt.Fprintln(os.Stderr, "--readonly requires --live <claude|codex|pi> and an existing readonly role")
		return 2
	}
	if *live != "" {
		if *deep || *verifyHooks || *dir != "." || *cfgPath != "" {
			fmt.Fprintln(os.Stderr, "run --live from the project root with its normal policy")
			return 2
		}
		return checkSession(*live, *asJSON, *readonly, os.Stdin, os.Stdout, os.Stderr)
	}
	if *verifyHooks && *deep {
		fmt.Fprintln(os.Stderr, "choose either --deep or --verify")
		return 2
	}
	home, _ := os.UserHomeDir()
	if *deep || *verifyHooks {
		engine, _, err := loadRuntimeAt(*dir, *cfgPath, runtimeOverrides{})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		if *verifyHooks {
			return runDoctorProtocolVerify(engine, *asJSON)
		}
		rep := agents.RunDeepAudit(home, *dir, engine)
		status := 0
		if len(rep.Skipped) != 0 {
			status = 2
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
			return status
		}

		fmt.Printf("fencectl Deep Host Security Audit\n")
		fmt.Printf("  Profile files  : %s (%d inspected)\n", rep.Coverage, rep.ConfigsAudited)
		if rep.Coverage == "complete" {
			fmt.Printf("  File heuristic : %d/100 (Grade %s)\n", rep.Score, rep.Grade)
		}
		fmt.Printf("  Agents         : %d on PATH, %d configured (runtime unverified)\n", rep.DetectedCount, rep.ConfiguredCount)
		fmt.Printf("  Skipped        : %d\n", len(rep.Skipped))
		fmt.Printf("  Global Configs : %d audited\n", rep.ConfigsAudited)
		fmt.Printf("  Findings       : %d\n", len(rep.Findings))
		for _, f := range rep.Findings {
			fmt.Printf("\n  [%s/%s] %s (%s)\n", strings.ToUpper(string(f.Action)), f.Severity, f.Title, f.RuleID)
			fmt.Printf("    file  : %s\n", f.File)
			fmt.Printf("    reason: %s\n", f.Reason)
			if f.Remediation != "" {
				fmt.Printf("    fix   : %s\n", f.Remediation)
			}
		}
		if len(rep.Recommendations) > 0 {
			fmt.Println("\nRecommendations:")
			for _, rec := range rep.Recommendations {
				fmt.Printf("  • %s\n", rec)
			}
		}
		return status
	}

	if *cfgPath != "" {
		fmt.Fprintln(os.Stderr, "use --config only with --deep or --verify. The inventory uses the project's normal policy.")
		return 2
	}
	infos, effective := inventory(home, *dir)
	status := 0
	if effective == nil {
		fmt.Fprintln(os.Stderr, "Effective policy unavailable. Check the user and project policy with fencectl policy validate.")
		status = 2
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(infos)
		return status
	}

	fmt.Println("fencectl Doctor — local configuration inventory")
	if effective != nil {
		fmt.Printf("  Effective policy: role=%s profile=%s mode=%s (runtime unverified)\n", effective.Role, effective.Profile, effective.Mode)
		if effective.ReviewEdits {
			note := effective.ReviewUnavailable
			if note == "" {
				note = "Operator changes still require file checks and terminal approval."
			}
			fmt.Printf("  review_edits enabled (base role=%s). %s\n", effective.BaseRole, note)
		}
	}
	fmt.Printf("  %-24s %-9s %-14s %-15s %s\n", "AGENT", "ON PATH", "HOOK STATUS", "TRUST", "ACTION / DETAIL")
	for _, info := range infos {
		det := "no"
		if info.Installed {
			det = "YES"
		}
		statusLabel := strings.ToUpper(info.Status)
		if info.Status == "unconfigured" {
			statusLabel = "unconfigured"
		}
		detail := info.InstallMethod
		if info.StatusDetail != "" {
			detail = info.StatusDetail
			if info.Mode != "" {
				detail = info.Scope + " " + info.Mode + "  " + detail
			}
		}
		fmt.Printf("  %-24s %-9s %-14s %-15s %s\n", info.Name, det, statusLabel, info.Trusted, detail)
	}
	fmt.Println("\nConfigured means a matching file only. Activation, host trust and runtime enforcement remain unverified.")
	for _, info := range infos {
		if info.LiveCheck != "" {
			fmt.Printf("After reviewing the %s hook, test %s then %s in one session. Run at the project root: %s\n", info.Name, info.LiveTools.Control, info.LiveTools.Restricted, info.LiveCheck)
		} else if info.LiveUnavailable != "" {
			fmt.Printf("%s live check unavailable. %s\n", info.Name, info.LiveUnavailable)
		}
	}
	fmt.Println("Use --verify for protocol examples only, or --deep to inspect selected user settings.")
	return status
}

func runDoctorProtocolVerify(engine *policy.Engine, asJSON bool) int {
	type probe struct {
		name      string
		dialect   string
		payload   string
		wantCode  int
		wantOut   string
		wantEmpty bool
		wantErr   string
	}
	probes := []probe{
		{
			name:      "claude PreToolUse Bash allow (empty stdout)",
			dialect:   "claude",
			payload:   `{"tool_name":"Bash","tool_input":{"command":"git status"}}`,
			wantCode:  0,
			wantEmpty: true,
		},
		{
			name:     "claude PreToolUse Bash deny JSON",
			dialect:  "claude",
			payload:  `{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`,
			wantCode: 0,
			wantOut:  `"permissionDecision":"deny"`,
		},
		{
			name:      "codex PreToolUse Bash allow (empty stdout)",
			dialect:   "codex",
			payload:   `{"tool_name":"Bash","tool_input":{"command":"git status"}}`,
			wantCode:  0,
			wantEmpty: true,
		},
		{
			name:      "codex PreToolUse Bash deny (exit 2 + stderr, empty stdout)",
			dialect:   "codex",
			payload:   `{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`,
			wantCode:  2,
			wantEmpty: true,
			wantErr:   "fs/rm-critical-path",
		},
		{
			name:      "codex PreToolUse apply_patch tampering .codex/hooks.json",
			dialect:   "codex",
			payload:   `{"tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Update File: .codex/hooks.json\n@@\n+bad\n*** End Patch"}}`,
			wantCode:  2,
			wantEmpty: true,
			wantErr:   "tool/agent-config-tamper",
		},
	}

	failed := 0
	results := map[string]bool{}
	if !asJSON {
		fmt.Println("Protocol self-check only. No host launched, trust or installation verified.")
	}
	for _, p := range probes {
		var stdout, stderr bytes.Buffer
		code := hook.Handle(p.dialect, strings.NewReader(p.payload), &stdout, &stderr, engine, nil)
		ok := code == p.wantCode
		if p.wantEmpty && strings.TrimSpace(stdout.String()) != "" {
			ok = false
		}
		if p.wantOut != "" && !strings.Contains(stdout.String(), p.wantOut) {
			ok = false
		}
		if p.wantErr != "" && !strings.Contains(stderr.String(), p.wantErr) {
			ok = false
		}
		results[p.name] = ok
		if !ok {
			failed++
		}
	}
	secret := "sk-" + "proj-TestVerifyKey1234567890abcd"
	dec := engine.EvaluateCommand("echo " + secret)
	safe := sanitizeDecisionForOutput(dec)
	results["decision formatting redacts a test credential"] = !strings.Contains(safe.Command, "TestVerifyKey1234567890abcd")
	if !results["decision formatting redacts a test credential"] {
		failed++
	}
	if asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"scope": "protocol_only", "host_verified": false, "tests": results, "failed": failed})
	} else {
		for name, pass := range results {
			label := "PASS"
			if !pass {
				label = "FAIL"
			}
			fmt.Printf("  [%s] %s\n", label, name)
		}
	}
	if failed != 0 {
		return 1
	}
	return 0
}

func runInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	force := fs.Bool("force", false, "overwrite existing .fencectl.yaml")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl init [--force]")
		return 2
	}
	const target = ".fencectl.yaml"
	if err := writeSamplePolicy(target, *force); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", target, err)
		return 1
	}
	fmt.Printf("Created %s\nReview it and run `fencectl policy validate`. Check client activation separately.\n", target)
	return 0
}

func writeSamplePolicy(path string, force bool) error {
	info, err := os.Lstat(path)
	if err == nil {
		if !force {
			return fmt.Errorf("file exists (use --force to replace a regular file)")
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("expected a regular policy file")
		}
		// A policy may share an inode with another name. Replace only this entry.
		return fsutil.AtomicWriteFile(path, []byte(samplePolicyYAML), info.Mode().Perm())
	}
	if !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(samplePolicyYAML)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}
