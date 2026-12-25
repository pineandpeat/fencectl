package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/pineandpeat/fencectl/internal/agents"
)

func runInstall(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl install <claude|codex|gemini|antigravity|cursor|pi|git-hook|all> [--dir path] [--global]")
		return 2
	}
	target := args[0]
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	dir := fs.String("dir", ".", "target project directory")
	global := fs.Bool("global", false, "install hooks globally into user home (~/.claude, ~/.codex, ~/.gemini, ~/.cursor, ~/.pi)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}

	var (
		written []string
		err     error
	)
	if *global {
		written, err = agents.InstallGlobal(target, "")
	} else {
		written, err = agents.Install(target, *dir)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "install error: %v\n", err)
		return 1
	}
	scope := "project"
	if *global {
		scope = "global (~)"
	}
	fmt.Printf("Installed fencectl hooks (%s) for %q:\n", scope, target)
	for _, f := range written {
		fmt.Printf("  + %s\n", f)
	}
	return 0
}

func runUninstall(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl uninstall <claude|codex|gemini|antigravity|cursor|pi|git-hook|all> [--dir path] [--global]")
		return 2
	}
	target := args[0]
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	dir := fs.String("dir", ".", "target project directory")
	global := fs.Bool("global", false, "remove hooks from user home (~/.claude, ~/.codex, ~/.gemini, ~/.cursor, ~/.pi)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}

	modified, err := agents.Uninstall(target, *dir, *global, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "uninstall error: %v\n", err)
		return 1
	}
	if len(modified) == 0 {
		fmt.Printf("No fencectl hooks found for %q.\n", target)
		return 0
	}
	fmt.Printf("Removed fencectl hooks for %q:\n", target)
	for _, f := range modified {
		fmt.Printf("  - %s\n", f)
	}
	return 0
}

func runDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	dir := fs.String("dir", ".", "workspace directory to check")
	deep := fs.Bool("deep", false, "audit global home AI agent configs (~/.claude, ~/.codex, ~/.gemini, ~/.pi, ~/.t3, ~/.cursor) and compute 0-100 posture score")
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	home, _ := os.UserHomeDir()
	if *deep {
		engine, _, err := loadRuntime(*cfgPath, "", "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		rep := agents.RunDeepAudit(home, *dir, engine)
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
			return 0
		}

		fmt.Printf("fencectl Deep Host Security Audit\n")
		fmt.Printf("  Security Score : %d/100 (Grade %s)\n", rep.Score, rep.Grade)
		fmt.Printf("  Agents         : %d detected, %d protected in workspace\n", rep.DetectedCount, rep.ProtectedCount)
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
		return 0
	}

	infos := agents.DetectAll(home, *dir)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(infos)
		return 0
	}

	fmt.Println("fencectl Doctor — AI Coding Agent Ecosystem Coverage (12 Ecosystems)")
	fmt.Printf("  %-26s %-11s %-11s %s\n", "AGENT", "DETECTED", "PROTECTED", "ENABLE COMMAND")
	for _, info := range infos {
		det := "no"
		if info.Installed {
			det = "YES"
		}
		prot := "no"
		if info.Protected {
			prot = "YES"
		}
		fmt.Printf("  %-26s %-11s %-11s %s\n", info.Name, det, prot, info.InstallMethod)
	}
	fmt.Println("\nTip: Run `fencectl doctor --deep` to audit global ~/.claude, ~/.codex, ~/.gemini, ~/.pi, ~/.t3, and ~/.cursor configs with a 0-100 security score.")
	return 0
}

func runInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	force := fs.Bool("force", false, "overwrite existing .fencectl.yaml")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	target := ".fencectl.yaml"
	if !*force {
		if _, err := os.Stat(target); err == nil {
			fmt.Fprintf(os.Stderr, "%s already exists (use --force to overwrite)\n", target)
			return 1
		}
	}
	if err := os.WriteFile(target, []byte(samplePolicyYAML), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", target, err)
		return 1
	}
	fmt.Printf("Created %s\nRun `fencectl policy validate` or `fencectl doctor --deep` to verify your security posture.\n", target)
	return 0
}
