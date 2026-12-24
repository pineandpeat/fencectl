package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/pineandpeat/fencectl/internal/agents"
	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/diffgate"
	"github.com/pineandpeat/fencectl/internal/hook"
	"github.com/pineandpeat/fencectl/internal/mcpguard"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/sarif"
	"github.com/pineandpeat/fencectl/internal/scanner"
)

// Version is overridden at build time via -ldflags.
var Version = "0.1.0"

const samplePolicyYAML = `# fencectl security policy configuration
# Docs: https://github.com/pineandpeat/fencectl
version: 1
default_action: allow
fail_closed: true
lock_file_path: .fencectl.lock

protected_paths:
  - .env
  - .env.*
  - ~/.ssh
  - ~/.aws
  - ~/.gnupg
  - ~/.npmrc
  - ~/.netrc
  - .github/workflows
  - .claude/settings.json
  - .codex/hooks.json
  - .gemini/settings.json
  - .cursor/hooks.json
  - .pi/extensions

custom_rules:
  - id: custom/prod-sql-drop
    title: Block destructive production SQL statements
    action: deny
    severity: critical
    commands:
      - psql
      - mysql
    arg_regex: "(?i)(drop\\s+database|truncate\\s+table)"
    reason: Destructive SQL statements require explicit manual execution.
    remediation: Use reviewed migration scripts instead of direct agent queries.
`

// Run executes the fencectl CLI and returns an OS exit code.
func Run(args []string) int {
	if len(args) == 0 {
		printUsage(os.Stdout)
		return 0
	}

	switch args[0] {
	case "scan":
		return runScan(args[1:])
	case "check":
		return runCheck(args[1:])
	case "exec":
		return runExec(args[1:])
	case "hook":
		return runHook(args[1:])
	case "mcp-proxy":
		return runMCPProxy(args[1:])
	case "diff-gate":
		return runDiffGate(args[1:])
	case "install":
		return runInstall(args[1:])
	case "doctor":
		return runDoctor(args[1:])
	case "audit":
		return runAudit(args[1:])
	case "verify":
		return runVerify(args[1:])
	case "init":
		return runInit(args[1:])
	case "version", "--version", "-v":
		fmt.Printf("fencectl %s\n", Version)
		return 0
	case "help", "--help", "-h":
		printUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", args[0])
		printUsage(os.Stderr)
		return 2
	}
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	asJSON := fs.Bool("json", false, "emit JSON output")
	asSARIF := fs.Bool("sarif", false, "emit SARIF 2.1.0 output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	targetDir := "."
	if fs.NArg() > 0 {
		targetDir = fs.Arg(0)
	}

	engine, _, err := loadRuntime(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	start := time.Now()
	report, err := scanner.ScanRepo(targetDir, engine)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		return 2
	}
	elapsedMs := time.Since(start).Milliseconds()

	switch {
	case *asSARIF:
		b, err := sarif.MarshalJSONIndent(Version, report.Findings)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sarif error: %v\n", err)
			return 2
		}
		fmt.Println(string(b))
	case *asJSON:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	default:
		sort.Strings(report.AgentsDetected)
		fmt.Printf("fencectl Repo Scan (%dms)\n", elapsedMs)
		fmt.Printf("  Target         : %s\n", report.RootDir)
		fmt.Printf("  Files Scanned  : %d\n", report.FilesScanned)
		if len(report.AgentsDetected) > 0 {
			fmt.Printf("  Agents Found   : %s\n", strings.Join(report.AgentsDetected, ", "))
		}
		fmt.Printf("  Findings       : %d\n", len(report.Findings))
		for _, f := range report.Findings {
			loc := f.File
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			fmt.Printf("\n  [%s/%s] %s (%s)\n", strings.ToUpper(string(f.Action)), f.Severity, f.Title, f.RuleID)
			fmt.Printf("    location: %s\n", loc)
			fmt.Printf("    reason  : %s\n", f.Reason)
			if f.Remediation != "" {
				fmt.Printf("    fix     : %s\n", f.Remediation)
			}
		}
	}

	return findingsExitCode(report.Findings)
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	asJSON := fs.Bool("json", false, "emit JSON output")
	logAudit := fs.Bool("audit", false, "record check in audit ledger")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cmdStr := strings.Join(fs.Args(), " ")
	if strings.TrimSpace(cmdStr) == "" {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read stdin: %v\n", err)
			return 2
		}
		cmdStr = strings.TrimSpace(string(b))
	}
	if cmdStr == "" {
		fmt.Fprintln(os.Stderr, "usage: fencectl check [--json] [--audit] <shell-command>")
		return 2
	}

	engine, ledger, err := loadRuntime(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	start := time.Now()
	dec := engine.EvaluateCommand(cmdStr)
	elapsedMs := time.Since(start).Milliseconds()

	if *logAudit {
		_, _ = ledger.Append("cli:check", dec, elapsedMs, nil)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(dec)
	} else {
		printDecision(os.Stdout, dec, elapsedMs)
	}

	switch dec.Action {
	case policy.ActionDeny:
		return 10
	case policy.ActionConfirm:
		return 11
	default:
		return 0
	}
}

func runExec(args []string) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	nonInteractive := fs.Bool("non-interactive", false, "deny commands requiring confirmation")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl exec [--non-interactive] -- <command...>")
		return 2
	}

	cmdStr := strings.Join(rest, " ")
	engine, ledger, err := loadRuntime(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	dec := engine.EvaluateCommand(cmdStr)
	if dec.Action == policy.ActionDeny {
		_, _ = ledger.Append("cli:exec", dec, 0, nil)
		printDecision(os.Stderr, dec, 0)
		return 10
	}
	if dec.Action == policy.ActionConfirm {
		printDecision(os.Stderr, dec, 0)
		if *nonInteractive || !confirmPrompt(os.Stdin, os.Stderr) {
			dec.Action = policy.ActionDeny
			_, _ = ledger.Append("cli:exec", dec, 0, nil)
			fmt.Fprintln(os.Stderr, "fencectl: execution aborted.")
			return 11
		}
	}

	start := time.Now()
	c := exec.Command("sh", "-c", cmdStr)
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	runErr := c.Run()
	elapsedMs := time.Since(start).Milliseconds()

	exitCode := 0
	if runErr != nil {
		if ee, ok := runErr.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			exitCode = 1
		}
	}
	_, _ = ledger.Append("cli:exec", dec, elapsedMs, &exitCode)
	return exitCode
}

func runHook(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl hook <claude|codex|gemini|antigravity|cursor|pi|opencode|generic> [--config path]")
		return 2
	}
	agent := args[0]
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	engine, ledger, err := loadRuntime(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	return hook.Handle(agent, os.Stdin, os.Stdout, os.Stderr, engine, ledger)
}

func runMCPProxy(args []string) int {
	fs := flag.NewFlagSet("mcp-proxy", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	name := fs.String("name", "", "server identifier for .fencectl.lock rug-pull pinning")
	lockPath := fs.String("lock", "", "override lockfile path (defaults to .fencectl.lock)")
	strictConfirm := fs.Bool("strict-confirm", true, "block tools/call requiring confirmation in headless stdio mode")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	upstream := fs.Args()
	if len(upstream) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl mcp-proxy [--name server-id] [--lock .fencectl.lock] -- <upstream-mcp-cmd...>")
		return 2
	}

	engine, ledger, err := loadRuntime(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	lp := *lockPath
	if lp == "" {
		lp = engine.Config().LockFilePath
	}

	p := &mcpguard.Proxy{
		ServerKey:     *name,
		Engine:        engine,
		Ledger:        ledger,
		LockPath:      lp,
		StrictConfirm: *strictConfirm,
	}
	if err := p.Run(context.Background(), os.Stdin, os.Stdout, os.Stderr, upstream); err != nil {
		fmt.Fprintf(os.Stderr, "fencectl mcp-proxy error: %v\n", err)
		return 1
	}
	return 0
}

func runDiffGate(args []string) int {
	fs := flag.NewFlagSet("diff-gate", flag.ContinueOnError)
	staged := fs.Bool("staged", false, "inspect git staged changes (--cached)")
	baseRef := fs.String("base", "", "inspect diff against base git ref (e.g. origin/main)")
	useStdin := fs.Bool("stdin", false, "read unified diff from stdin")
	asJSON := fs.Bool("json", false, "emit JSON output")
	asSARIF := fs.Bool("sarif", false, "emit SARIF 2.1.0 output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var (
		rep *diffgate.Report
		err error
	)
	if *useStdin {
		raw, rErr := io.ReadAll(os.Stdin)
		if rErr != nil {
			fmt.Fprintf(os.Stderr, "read stdin: %v\n", rErr)
			return 2
		}
		rep = diffgate.InspectUnifiedDiff(string(raw))
	} else {
		rep, err = diffgate.RunGitDiff(".", *staged, *baseRef)
		if err != nil {
			fmt.Fprintf(os.Stderr, "diff-gate error: %v\n", err)
			return 2
		}
	}

	switch {
	case *asSARIF:
		b, sErr := sarif.MarshalJSONIndent(Version, rep.Findings)
		if sErr != nil {
			fmt.Fprintf(os.Stderr, "sarif error: %v\n", sErr)
			return 2
		}
		fmt.Println(string(b))
	case *asJSON:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	default:
		fmt.Printf("fencectl Diff Gate (files=%d, added_lines=%d, findings=%d)\n", rep.FilesChanged, rep.LinesAdded, len(rep.Findings))
		for _, f := range rep.Findings {
			fmt.Printf("  [%s/%s] %s (%s:%d)\n    %s\n", strings.ToUpper(string(f.Action)), f.Severity, f.Title, f.File, f.Line, f.Reason)
			if f.Remediation != "" {
				fmt.Printf("    fix: %s\n", f.Remediation)
			}
		}
	}

	return findingsExitCode(rep.Findings)
}

func runInstall(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl install <claude|codex|gemini|antigravity|cursor|pi|git-hook|all> [--dir path]")
		return 2
	}
	target := args[0]
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	dir := fs.String("dir", ".", "target project directory")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}

	written, err := agents.Install(target, *dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "install error: %v\n", err)
		return 1
	}
	fmt.Printf("Installed fencectl hooks for %q:\n", target)
	for _, f := range written {
		fmt.Printf("  + %s\n", f)
	}
	return 0
}

func runDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	dir := fs.String("dir", ".", "workspace directory to check")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	home, _ := os.UserHomeDir()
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
	return 0
}

func runAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	limit := fs.Int("limit", 20, "number of recent entries to display")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	_, ledger, err := loadRuntime(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	sum, entries, err := ledger.Summarize()
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit error: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"summary": sum, "recent": tailEntries(entries, *limit)})
		return 0
	}

	badge := "VALID (SHA-256 chain intact)"
	if !sum.ChainValid {
		badge = "INVALID (TAMPERING DETECTED)"
	}
	fmt.Printf("fencectl Audit Summary\n")
	fmt.Printf("  Integrity : %s\n", badge)
	fmt.Printf("  Total     : %d  (allow=%d, confirm=%d, deny=%d)\n", sum.Total, sum.Allowed, sum.Confirmed, sum.Denied)

	recent := tailEntries(entries, *limit)
	if len(recent) > 0 {
		fmt.Printf("\nRecent Decisions (last %d):\n", len(recent))
		for _, e := range recent {
			ts := e.Timestamp
			if len(ts) >= 19 {
				ts = ts[:19]
			}
			fmt.Printf("  #%d [%s] %-7s (%s) %s\n", e.Seq, ts, strings.ToUpper(string(e.Action)), e.Source, truncate(e.Command, 80))
		}
	}
	return 0
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, ledger, err := loadRuntime(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	n, err := ledger.Verify()
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
		return 1
	}
	fmt.Printf("OK: verified %d hash-chained audit records.\n", n)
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
	fmt.Printf("Created %s\nRun `fencectl doctor` to see detected AI agents, or `fencectl install all` to protect this repo.\n", target)
	return 0
}

func loadRuntime(cfgPath string) (*policy.Engine, *audit.Ledger, error) {
	cfg, err := policy.LoadConfig(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		return nil, nil, err
	}
	return engine, audit.Open(cfg.AuditLogPath), nil
}

func findingsExitCode(findings []policy.Finding) int {
	code := 0
	for _, f := range findings {
		if f.Action == policy.ActionDeny {
			return 10
		}
		if f.Action == policy.ActionConfirm && code == 0 {
			code = 11
		}
	}
	return code
}

func printDecision(w io.Writer, dec policy.Decision, elapsedMs int64) {
	fmt.Fprintf(w, "[%s] parsed=%d commands (%dms)\n", strings.ToUpper(string(dec.Action)), dec.Parsed, elapsedMs)
	for _, f := range dec.Findings {
		fmt.Fprintf(w, "  - (%s/%s) %s: %s\n", f.RuleID, f.Severity, f.Title, f.Reason)
		if f.Remediation != "" {
			fmt.Fprintf(w, "    fix: %s\n", f.Remediation)
		}
	}
}

func confirmPrompt(in io.Reader, out io.Writer) bool {
	fmt.Fprint(out, "Proceed anyway? [y/N]: ")
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes"
}

func tailEntries(entries []audit.Entry, limit int) []audit.Entry {
	if limit <= 0 || len(entries) <= limit {
		return entries
	}
	return entries[len(entries)-limit:]
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `fencectl %s — Local-first security control plane for AI coding agents

Usage:
  fencectl scan [dir] [--json] [--sarif]                 Audit repo configs, hooks, rules, skills & MCP across 12 AI ecosystems
  fencectl check [--json] [--audit] <shell-command>      AST-evaluate a shell command (exit 0=allow, 10=deny, 11=confirm)
  fencectl exec [--non-interactive] -- <command...>      Guard and execute a shell command with audit logging
  fencectl hook <agent>                                  Native hook handler (claude|codex|gemini|antigravity|cursor|pi|opencode|generic)
  fencectl mcp-proxy [--name id] -- <mcp-server...>      MCP firewall: tools/call guard + tools/list poisoning + SHA-256 rug-pull lock
  fencectl diff-gate [--staged|--base ref|--stdin]       Block secrets, test tampering (.skip/ts-ignore), and TLS regressions in diffs
  fencectl install <agent|git-hook|all> [--dir path]     One-command hook & extension installer for AI coding agents
  fencectl doctor [--dir path] [--json]                  Detect all installed AI coding agents and security coverage
  fencectl audit [--limit 20] [--json]                   Inspect tamper-evident SHA-256 hash-chained audit ledger
  fencectl verify                                        Cryptographically verify audit ledger integrity
  fencectl init [--force]                                Create starter .fencectl.yaml policy
  fencectl version
`, Version)
}
