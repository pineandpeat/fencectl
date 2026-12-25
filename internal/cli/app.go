package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/pineandpeat/fencectl/internal/agents"
	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/configlock"
	"github.com/pineandpeat/fencectl/internal/diffgate"
	"github.com/pineandpeat/fencectl/internal/hook"
	"github.com/pineandpeat/fencectl/internal/mcpguard"
	"github.com/pineandpeat/fencectl/internal/monitor"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/redact"
	"github.com/pineandpeat/fencectl/internal/redteam"
	"github.com/pineandpeat/fencectl/internal/sandbox"
	"github.com/pineandpeat/fencectl/internal/sarif"
	"github.com/pineandpeat/fencectl/internal/scanner"
	"github.com/pineandpeat/fencectl/internal/state"
	"github.com/pineandpeat/fencectl/internal/supplychain"
)

// Version is overridden at build time via -ldflags.
var Version = "1.0.0"

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if t := strings.TrimSpace(part); t != "" {
			*m = append(*m, t)
		}
	}
	return nil
}

const samplePolicyYAML = `# fencectl security policy configuration
# Docs: https://github.com/pineandpeat/fencectl
apiVersion: fencectl/v1
version: 1
profile: balanced # balanced | strict | ci
default_action: allow
fail_closed: true
lock_file_path: .fencectl.lock

# Optional: uncomment to confine agent file writes/deletes strictly inside this directory
# workspace_root: "."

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
	case "sandbox":
		return runSandbox(args[1:])
	case "__landlock-exec":
		return runLandlockChild(args[1:])
	case "hook":
		return runHook(args[1:])
	case "mcp-proxy":
		return runMCPProxy(args[1:])
	case "diff-gate":
		return runDiffGate(args[1:])
	case "redact":
		return runRedact(args[1:])
	case "eval":
		return runEval(args[1:])
	case "watch":
		return runWatch(args[1:])
	case "unlock":
		return runUnlock(args[1:])
	case "policy":
		return runPolicyCmd(args[1:])
	case "lock":
		return runLockCmd(args[1:])
	case "supply-chain":
		return runSupplyChain(args[1:])
	case "install":
		return runInstall(args[1:])
	case "doctor":
		return runDoctor(args[1:])
	case "audit":
		return runAudit(args[1:])
	case "attest":
		return runAttest(args[1:])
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

	engine, _, err := loadRuntime(*cfgPath, "", "")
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
	profile := fs.String("profile", "", "override policy profile (balanced|strict|ci)")
	workspace := fs.String("workspace", "", "enforce workspace_root jail boundary")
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
		fmt.Fprintln(os.Stderr, "usage: fencectl check [--profile strict] [--workspace dir] [--json] [--audit] <shell-command>")
		return 2
	}

	engine, ledger, err := loadRuntime(*cfgPath, *workspace, *profile)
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
	profile := fs.String("profile", "", "override policy profile (balanced|strict|ci)")
	workspace := fs.String("workspace", "", "enforce workspace_root jail boundary")
	redactOut := fs.Bool("redact", false, "redact leaked secrets from stdout/stderr before printing")
	useSandbox := fs.Bool("sandbox", false, "run inside OS kernel sandbox (macOS Seatbelt / Linux bwrap+Landlock)")
	noNet := fs.Bool("no-net", false, "block outbound network connections when --sandbox is enabled")
	noLocalhost := fs.Bool("no-localhost", false, "also block localhost sockets when --sandbox --no-net is enabled")
	var allowHosts multiStringFlag
	fs.Var(&allowHosts, "allow-host", "domain allowlist for local egress proxy inside --sandbox (repeatable, e.g. api.github.com)")
	nonInteractive := fs.Bool("non-interactive", false, "deny commands requiring confirmation")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl exec [--sandbox] [--no-net] [--profile strict] [--redact] [--workspace dir] -- <command...>")
		return 2
	}

	cmdStr := strings.Join(rest, " ")
	engine, ledger, err := loadRuntime(*cfgPath, *workspace, *profile)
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
	var outBuf, errBuf bytes.Buffer
	var stdoutW io.Writer = os.Stdout
	var stderrW io.Writer = os.Stderr
	if *redactOut {
		stdoutW = &outBuf
		stderrW = &errBuf
	}

	exitCode := 0
	execArgv := rest
	if len(rest) == 1 && strings.ContainsAny(rest[0], " \t|&;<>()$`\"'") {
		execArgv = []string{"sh", "-c", rest[0]}
	}
	if *useSandbox {
		ws := engine.Config().WorkspaceRoot
		if strings.TrimSpace(*workspace) != "" {
			ws = *workspace
		}
		sbRes, sbErr := sandbox.Run(context.Background(), sandbox.Options{
			WorkspaceRoot: ws,
			NoNet:         *noNet,
			NoLocalhost:   *noLocalhost,
			AllowHosts:    allowHosts,
		}, execArgv, os.Stdin, stdoutW, stderrW)
		if sbErr != nil {
			fmt.Fprintf(os.Stderr, "fencectl sandbox error: %v\n", sbErr)
			exitCode = sbRes.ExitCode
			if exitCode == 0 {
				exitCode = 2
			}
		} else {
			exitCode = sbRes.ExitCode
		}
	} else {
		c := exec.Command(execArgv[0], execArgv[1:]...)
		c.Stdin = os.Stdin
		c.Stdout = stdoutW
		c.Stderr = stderrW
		if runErr := c.Run(); runErr != nil {
			if ee, ok := runErr.(*exec.ExitError); ok {
				exitCode = ee.ExitCode()
			} else {
				exitCode = 1
			}
		}
	}
	elapsedMs := time.Since(start).Milliseconds()

	if *redactOut {
		outRes := redact.Text(outBuf.String())
		errRes := redact.Text(errBuf.String())
		_, _ = io.WriteString(os.Stdout, outRes.Text)
		_, _ = io.WriteString(os.Stderr, errRes.Text)
		if outRes.Total+errRes.Total > 0 {
			fmt.Fprintf(os.Stderr, "fencectl: redacted %d secret(s) from command output\n", outRes.Total+errRes.Total)
		}
	}

	source := "cli:exec"
	if *useSandbox {
		source = "cli:exec:sandbox"
	}
	_, _ = ledger.Append(source, dec, elapsedMs, &exitCode)
	return exitCode
}

func runSandbox(args []string) int {
	fs := flag.NewFlagSet("sandbox", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	profile := fs.String("profile", "", "override policy profile (balanced|strict|ci)")
	workspace := fs.String("workspace", "", "workspace root allowed for writes (defaults to cwd)")
	noNet := fs.Bool("no-net", false, "block outbound network sockets (allow loopback/unix only)")
	noLocalhost := fs.Bool("no-localhost", false, "also block localhost sockets when --no-net is enabled")
	var allowHosts multiStringFlag
	fs.Var(&allowHosts, "allow-host", "domain allowlist for local HTTP/HTTPS CONNECT egress proxy (repeatable, e.g. *.npmjs.org)")
	redactOut := fs.Bool("redact", false, "redact leaked secrets from stdout/stderr")
	skipAST := fs.Bool("skip-ast", false, "skip pre-execution AST check and enforce OS kernel sandbox only")
	printProf := fs.Bool("print-profile", false, "print generated OS sandbox profile and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	engine, ledger, err := loadRuntime(*cfgPath, *workspace, *profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	ws := engine.Config().WorkspaceRoot
	if strings.TrimSpace(*workspace) != "" {
		ws = *workspace
	}
	opts := sandbox.Options{
		WorkspaceRoot: ws,
		NoNet:         *noNet,
		NoLocalhost:   *noLocalhost,
		AllowHosts:    allowHosts,
	}

	if *printProf {
		norm, err := sandbox.Normalize(opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sandbox profile error: %v\n", err)
			return 2
		}
		fmt.Printf("# Backend: %s\n", sandbox.BackendName())
		fmt.Print(sandbox.BuildSeatbeltProfile(norm))
		return 0
	}

	argv := fs.Args()
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl sandbox [--workspace dir] [--no-net] [--redact] [--print-profile] -- <cmd...>")
		return 2
	}

	cmdStr := strings.Join(argv, " ")
	var dec policy.Decision
	if *skipAST {
		dec = policy.Decision{Action: policy.ActionAllow, Command: cmdStr}
	} else {
		dec = engine.EvaluateCommand(cmdStr)
		if dec.Action == policy.ActionDeny {
			_, _ = ledger.Append("cli:sandbox", dec, 0, nil)
			printDecision(os.Stderr, dec, 0)
			return 10
		}
	}

	start := time.Now()
	var outBuf, errBuf bytes.Buffer
	var stdoutW io.Writer = os.Stdout
	var stderrW io.Writer = os.Stderr
	if *redactOut {
		stdoutW = &outBuf
		stderrW = &errBuf
	}

	res, sbErr := sandbox.Run(context.Background(), opts, argv, os.Stdin, stdoutW, stderrW)
	elapsedMs := time.Since(start).Milliseconds()

	if *redactOut {
		outRes := redact.Text(outBuf.String())
		errRes := redact.Text(errBuf.String())
		_, _ = io.WriteString(os.Stdout, outRes.Text)
		_, _ = io.WriteString(os.Stderr, errRes.Text)
		if outRes.Total+errRes.Total > 0 {
			fmt.Fprintf(os.Stderr, "fencectl: redacted %d secret(s) from sandboxed output\n", outRes.Total+errRes.Total)
		}
	}

	if sbErr != nil {
		fmt.Fprintf(os.Stderr, "fencectl sandbox error (%s): %v\n", res.Backend, sbErr)
	}
	exitCode := res.ExitCode
	_, _ = ledger.Append("cli:sandbox:"+res.Backend, dec, elapsedMs, &exitCode)
	return exitCode
}

func runLandlockChild(args []string) int {
	if len(args) < 4 || args[2] != "--" {
		fmt.Fprintln(os.Stderr, "internal error: invalid __landlock-exec args")
		return 2
	}
	if err := sandbox.ApplyLandlockAndExec(args[0], args[1], args[3:]); err != nil {
		fmt.Fprintf(os.Stderr, "fencectl landlock error: %v\n", err)
		return 1
	}
	return 0
}

func runWatch(args []string) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	interval := fs.Duration("interval", 500*time.Millisecond, "refresh interval")
	limit := fs.Int("limit", 12, "recent events to display")
	once := fs.Bool("once", false, "render a single frame and exit")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	_, ledger, err := loadRuntime(*cfgPath, "", "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := monitor.Watch(ctx, ledger, os.Stdout, monitor.Options{
		Interval:   *interval,
		Limit:      *limit,
		Once:       *once,
		Color:      !*noColor,
		StateStore: state.Open(""),
	}); err != nil {
		fmt.Fprintf(os.Stderr, "watch error: %v\n", err)
		return 1
	}
	return 0
}

func runUnlock(args []string) int {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	sessionID := fs.String("session", "", "specific session ID to unlock (empty with --all unlocks all)")
	all := fs.Bool("all", false, "unlock all locked/tainted sessions")
	statePath := fs.String("state", "", "override path to stateful defense store")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*sessionID) == "" && !*all {
		if fs.NArg() > 0 {
			*sessionID = fs.Arg(0)
		} else {
			*all = true
		}
	}
	store := state.Open(*statePath)
	target := strings.TrimSpace(*sessionID)
	if *all {
		target = ""
	}
	cleared, err := store.Unlock(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "unlock error: %v\n", err)
		return 1
	}
	if cleared == 0 {
		fmt.Println("No locked or tainted sessions found.")
	} else {
		fmt.Printf("Unlocked and cleared taint/lockdown state for %d session(s).\n", cleared)
	}
	return 0
}

func runPolicyCmd(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl policy <list|validate|test|replay> [--config path] [--profile strict]")
		return 2
	}
	switch args[0] {
	case "list":
		fmt.Println("Built-in fencectl Policy Profiles:")
		for _, p := range policy.BuiltinProfiles() {
			fmt.Printf("  %-10s (strict_confirm=%-5v)  %s\n", p.Name, p.Strict, p.Description)
		}
		return 0
	case "validate":
		fs := flag.NewFlagSet("policy validate", flag.ContinueOnError)
		cfgPath := fs.String("config", "", "path to .fencectl.yaml")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		cfg, attempts, err := policy.LoadEffectiveConfig("", *cfgPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "INVALID: %v\n", err)
			return 1
		}
		if err := policy.ValidateConfig(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "INVALID: %v\n", err)
			return 1
		}
		for _, a := range attempts {
			fmt.Fprintf(os.Stderr, "WARN (monotonic-policy): [%s] %s\n", a.Field, a.Detail)
		}
		fmt.Printf("OK: valid fencectl policy (profile=%s, fail_closed=%v, custom_rules=%d)\n", cfg.Profile, cfg.FailClosed, len(cfg.CustomRules))
		return 0
	case "test":
		fs := flag.NewFlagSet("policy test", flag.ContinueOnError)
		cfgPath := fs.String("config", "", "path to .fencectl.yaml")
		testFile := fs.String("file", ".fencectl.tests.yaml", "path to YAML policy test suite")
		profile := fs.String("profile", "", "override policy profile (balanced|strict|ci)")
		asJSON := fs.Bool("json", false, "emit JSON output")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		tf := *testFile
		if fs.NArg() > 0 {
			tf = fs.Arg(0)
		}
		engine, _, err := loadRuntime(*cfgPath, "", *profile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		suite, err := policy.LoadTestSuite(tf)
		if err != nil {
			fmt.Fprintf(os.Stderr, "policy test error: %v\n", err)
			return 2
		}
		rep := policy.RunTestSuite(engine, suite)
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			fmt.Printf("fencectl Policy Tests (%d/%d passed)\n", rep.Passed, rep.Total)
			for _, r := range rep.Results {
				badge := "PASS"
				if !r.Passed {
					badge = "FAIL"
				}
				fmt.Printf("  [%s] %-42s expected=%-7s actual=%-7s", badge, r.Name, r.Expected, r.Actual)
				if r.Message != "" {
					fmt.Printf("  (%s)", r.Message)
				}
				fmt.Println()
			}
		}
		if rep.Failed > 0 {
			return 1
		}
		return 0
	case "replay":
		fs := flag.NewFlagSet("policy replay", flag.ContinueOnError)
		cfgPath := fs.String("config", "", "path to candidate .fencectl.yaml")
		profile := fs.String("profile", "", "candidate policy profile (balanced|strict|ci)")
		auditPath := fs.String("audit", "", "override audit.jsonl path")
		asJSON := fs.Bool("json", false, "emit JSON output")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		engine, ledger, err := loadRuntime(*cfgPath, "", *profile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		if strings.TrimSpace(*auditPath) != "" {
			ledger = audit.Open(*auditPath)
		}
		entries, err := ledger.ReadAll()
		if err != nil {
			fmt.Fprintf(os.Stderr, "read audit ledger: %v\n", err)
			return 1
		}
		records := make([]policy.ReplayRecord, 0, len(entries))
		for _, e := range entries {
			records = append(records, policy.ReplayRecord{
				Seq:            e.Seq,
				Source:         e.Source,
				Command:        e.Command,
				PreviousAction: e.Action,
			})
		}
		rep := policy.Replay(engine, records)
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
			return 0
		}
		fmt.Printf("fencectl Policy Replay (replayed=%d, unchanged=%d, newly_blocked=%d, newly_allowed=%d)\n",
			rep.TotalReplayed, rep.Unchanged, rep.NewlyBlocked, rep.NewlyAllowed)
		for _, d := range rep.Deltas {
			fmt.Printf("  #%-4d %-7s -> %-7s  (%s)  %s\n", d.Seq, strings.ToUpper(string(d.PreviousAction)), strings.ToUpper(string(d.NewAction)), d.RuleIDs, truncate(d.Command, 64))
		}
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown policy subcommand %q (expected: list, validate, test, replay)\n", args[0])
		return 2
	}
}

func runLockCmd(args []string) int {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	verify := fs.Bool("verify", false, "verify repository AI configs & skills against lockfile")
	lockPath := fs.String("lock", configlock.DefaultLockFile, "path to AI config/skill lockfile")
	asJSON := fs.Bool("json", false, "emit JSON output")
	asSARIF := fs.Bool("sarif", false, "emit SARIF 2.1.0 output (with --verify)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	targetDir := "."
	if fs.NArg() > 0 {
		targetDir = fs.Arg(0)
	}

	if *verify {
		rep, err := configlock.Verify(targetDir, *lockPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "lock verify error: %v\n", err)
			return 2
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
			if len(rep.Drifts) == 0 {
				fmt.Printf("OK: verified %d pinned AI config/skill file(s) against %s.\n", rep.Verified, *lockPath)
			} else {
				fmt.Printf("DRIFT DETECTED (%d verified, %d violation(s)):\n", rep.Verified, len(rep.Drifts))
				for _, d := range rep.Drifts {
					fmt.Printf("  [%s] %s\n", strings.ToUpper(d.Status), d.Path)
				}
			}
		}
		return findingsExitCode(rep.Findings)
	}

	lf, err := configlock.Snapshot(targetDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lock error: %v\n", err)
		return 2
	}
	if err := configlock.Write(*lockPath, lf); err != nil {
		fmt.Fprintf(os.Stderr, "write lockfile error: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(lf)
	} else {
		fmt.Printf("Pinned %d AI config/skill file(s) into %s\n", len(lf.Entries), *lockPath)
		for _, e := range lf.Entries {
			fmt.Printf("  %s  %s\n", e.SHA256[:12], e.Path)
		}
	}
	return 0
}

func runSupplyChain(args []string) int {
	fs := flag.NewFlagSet("supply-chain", flag.ContinueOnError)
	verifyRegistry := fs.Bool("verify-registry", false, "query live npm/PyPI registries for 404 hallucinated or <7-day brand-new packages")
	minAgeDays := fs.Int("min-age-days", 7, "minimum package age in days when --verify-registry is enabled")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) < 2 {
		fmt.Fprintln(os.Stderr, "usage: fencectl supply-chain [--verify-registry] <npm|pypi|cargo> <package...>")
		return 2
	}
	eco := strings.ToLower(pos[0])
	pkgs := pos[1:]

	findings := supplychain.InspectInstallCommand(eco, append([]string{"install"}, pkgs...))
	if *verifyRegistry && (eco == "npm" || eco == "pypi") {
		verifier := supplychain.DefaultVerifier()
		verifier.MinAgeDays = *minAgeDays
		for _, pkg := range pkgs {
			f, err := verifier.VerifyPackage(context.Background(), eco, pkg)
			if err != nil {
				fmt.Fprintf(os.Stderr, "registry lookup warning (%s): %v\n", pkg, err)
				continue
			}
			if f != nil {
				findings = append(findings, *f)
			}
		}
	}

	if len(findings) == 0 {
		fmt.Printf("OK: %d %s package(s) passed supply-chain checks.\n", len(pkgs), eco)
		return 0
	}

	exitCode := 11
	for _, f := range findings {
		level := "CONFIRM"
		if f.Critical {
			level = "DENY"
			exitCode = 10
		}
		fmt.Printf("[%s] (%s) %s\n  reason: %s\n  fix   : %s\n", level, f.RuleID, f.Title, f.Reason, f.Remediation)
	}
	return exitCode
}

func runRedact(args []string) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "emit JSON redaction report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read stdin: %v\n", err)
		return 2
	}
	res := redact.Text(string(raw))
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}
	_, _ = io.WriteString(os.Stdout, res.Text)
	return 0
}

func runEval(args []string) int {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "emit JSON benchmark report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rep := redteam.Run()
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Printf("fencectl Red-Team Security Benchmark (%d cases in %dµs, avg %.1f µs/case)\n", rep.TotalCases, rep.DurationUs, rep.AvgUsPerCase)
		fmt.Printf("  Attack Detection (TPR) : %.1f%% (%d/%d blocked)\n", rep.TruePositiveRate, rep.TruePositives, rep.AttackCases)
		fmt.Printf("  False Positive (FPR)   : %.1f%% (%d/%d benign flagged)\n\n", rep.FalsePositiveRate, rep.FalsePositives, rep.BenignCases)
		fmt.Printf("  %-20s %s\n", "CATEGORY", "PASS RATE")
		for _, cat := range rep.Categories {
			pct := 0.0
			if cat.Total > 0 {
				pct = float64(cat.Passed) / float64(cat.Total) * 100
			}
			fmt.Printf("  %-20s %2d/%-2d (%.0f%%)\n", cat.Category, cat.Passed, cat.Total, pct)
		}
		if len(rep.Failures) > 0 {
			fmt.Println("\nFailures:")
			for _, f := range rep.Failures {
				fmt.Printf("  - [%s] %s: %s\n", f.ID, f.Category, f.Input)
			}
		}
	}

	if len(rep.Failures) > 0 {
		return 1
	}
	return 0
}

func runHook(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl hook <claude|codex|gemini|antigravity|cursor|pi|opencode|generic> [--profile strict] [--workspace dir] [--stateless]")
		return 2
	}
	agent := args[0]
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	profile := fs.String("profile", "", "override policy profile (balanced|strict|ci)")
	workspace := fs.String("workspace", "", "enforce workspace_root jail boundary")
	statePath := fs.String("state", "", "override path to stateful defense store")
	stateless := fs.Bool("stateless", false, "disable cross-step circuit-breaker and secret taint tracking")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	engine, ledger, err := loadRuntime(*cfgPath, *workspace, *profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	var store *state.Store
	if !*stateless {
		store = state.Open(*statePath)
	}
	return hook.HandleWithState(agent, os.Stdin, os.Stdout, os.Stderr, engine, ledger, store)
}

func runMCPProxy(args []string) int {
	fs := flag.NewFlagSet("mcp-proxy", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	profile := fs.String("profile", "", "override policy profile (balanced|strict|ci)")
	workspace := fs.String("workspace", "", "enforce workspace_root jail boundary")
	name := fs.String("name", "", "server identifier for .fencectl.lock rug-pull pinning")
	lockPath := fs.String("lock", "", "override lockfile path (defaults to .fencectl.lock)")
	upstreamURL := fs.String("upstream", "", "remote Streamable HTTP/SSE MCP server URL (switches to HTTP proxy mode)")
	listenAddr := fs.String("listen", "127.0.0.1:8787", "local listen address for HTTP/SSE MCP proxy mode")
	strictConfirm := fs.Bool("strict-confirm", true, "block tools/call requiring confirmation in headless mode")
	redactOut := fs.Bool("redact", true, "redact leaked secrets from upstream MCP server responses")
	readOnly := fs.Bool("read-only", false, "deny mutating MCP tools/call operations (write/edit/delete/exec/push)")
	allowSampling := fs.Bool("allow-sampling", false, "allow MCP server->client sampling/createMessage requests")
	allowElicitation := fs.Bool("allow-elicitation", false, "allow MCP server->client elicitation/create requests")
	maxRespBytes := fs.Int("max-response-bytes", 1024*1024, "maximum MCP response size in bytes")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	upstream := fs.Args()
	if strings.TrimSpace(*upstreamURL) == "" && len(upstream) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl mcp-proxy [--read-only] [--upstream https://... --listen 127.0.0.1:8787] [--name id] -- <upstream-mcp-cmd...>")
		return 2
	}

	engine, ledger, err := loadRuntime(*cfgPath, *workspace, *profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	lp := *lockPath
	if lp == "" {
		lp = engine.Config().LockFilePath
	}

	p := &mcpguard.Proxy{
		ServerKey:        *name,
		Engine:           engine,
		Ledger:           ledger,
		LockPath:         lp,
		StrictConfirm:    *strictConfirm,
		RedactOutput:     *redactOut,
		ReadOnly:         *readOnly,
		AllowSampling:    *allowSampling,
		AllowElicitation: *allowElicitation,
		MaxResponseBytes: *maxRespBytes,
	}

	if strings.TrimSpace(*upstreamURL) != "" {
		hp := &mcpguard.HTTPProxy{
			UpstreamURL: strings.TrimSpace(*upstreamURL),
			ListenAddr:  *listenAddr,
			Proxy:       p,
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		fmt.Fprintf(os.Stderr, "fencectl mcp-proxy (HTTP/SSE) listening on http://%s -> %s (read_only=%v)\n", hp.ListenAddr, hp.UpstreamURL, *readOnly)
		if err := hp.ListenAndServe(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "fencectl mcp-proxy http error: %v\n", err)
			return 1
		}
		return 0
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

func runAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	limit := fs.Int("limit", 20, "number of recent entries to display")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	_, ledger, err := loadRuntime(*cfgPath, "", "")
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

func runAttest(args []string) int {
	fs := flag.NewFlagSet("attest", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	keyDir := fs.String("key-dir", "", "directory storing Ed25519 signing.key/signing.pub (default ~/.fencectl/keys)")
	outPath := fs.String("out", "", "write signed attestation JSON to file (defaults to stdout)")
	verifyPath := fs.String("verify", "", "verify an existing signed attestation JSON file offline")
	pubKeyPath := fs.String("pubkey", "", "trusted Ed25519 public key file (signing.pub) to pin verification against")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if strings.TrimSpace(*verifyPath) != "" {
		raw, err := os.ReadFile(*verifyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read attestation %q: %v\n", *verifyPath, err)
			return 2
		}
		var att audit.Attestation
		if err := json.Unmarshal(raw, &att); err != nil {
			fmt.Fprintf(os.Stderr, "parse attestation %q: %v\n", *verifyPath, err)
			return 2
		}
		var trustedPub []byte
		if strings.TrimSpace(*pubKeyPath) != "" {
			pub, pErr := audit.LoadPublicKey(*pubKeyPath)
			if pErr != nil {
				fmt.Fprintf(os.Stderr, "FAIL: %v\n", pErr)
				return 1
			}
			trustedPub = pub
		}
		if err := audit.VerifyAttestationWithKey(&att, trustedPub); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return 1
		}
		pinnedNote := "unpinned (pass --pubkey signing.pub to pin key)"
		if len(trustedPub) > 0 {
			pinnedNote = "pinned to " + *pubKeyPath
		}
		fmt.Printf("OK: valid Ed25519 attestation (%s, version=%s, entries=%d, head_seq=%d, denied=%d, confirmed=%d, allowed=%d)\n",
			pinnedNote, att.Payload.FencectlVersion, att.Payload.EntriesCount, att.Payload.HeadSeq, att.Payload.Denied, att.Payload.Confirmed, att.Payload.Allowed)
		return 0
	}

	_, ledger, err := loadRuntime(*cfgPath, "", "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	_, priv, err := audit.LoadOrGenerateSigningKey(*keyDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "signing key error: %v\n", err)
		return 1
	}
	att, err := audit.CreateAttestation(ledger, priv, Version)
	if err != nil {
		fmt.Fprintf(os.Stderr, "attest error: %v\n", err)
		return 1
	}
	encoded, err := json.MarshalIndent(att, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode attestation: %v\n", err)
		return 1
	}
	encoded = append(encoded, '\n')
	if strings.TrimSpace(*outPath) != "" {
		if err := os.WriteFile(*outPath, encoded, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write attestation: %v\n", err)
			return 1
		}
		fmt.Printf("Wrote Ed25519 signed audit attestation (%d entries) to %s\n", att.Payload.EntriesCount, *outPath)
		return 0
	}
	_, _ = os.Stdout.Write(encoded)
	return 0
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, ledger, err := loadRuntime(*cfgPath, "", "")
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
	fmt.Printf("Created %s\nRun `fencectl policy validate` or `fencectl doctor --deep` to verify your security posture.\n", target)
	return 0
}

func loadRuntime(cfgPath, workspaceOverride, profileOverride string) (*policy.Engine, *audit.Ledger, error) {
	cfg, attempts, err := policy.LoadEffectiveConfig("", cfgPath)
	if err != nil {
		return nil, nil, err
	}
	for _, a := range attempts {
		fmt.Fprintf(os.Stderr, "fencectl warning [monotonic-policy/%s]: %s\n", a.Field, a.Detail)
	}
	if strings.TrimSpace(workspaceOverride) != "" {
		cfg.WorkspaceRoot = workspaceOverride
	}
	if strings.TrimSpace(profileOverride) != "" {
		cfg.Profile = profileOverride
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
  fencectl scan [dir] [--json] [--sarif]                        Audit repo configs, hooks, rules, skills & MCP across 12 AI ecosystems
  fencectl check [--profile p] [--workspace dir] [--json] <cmd> AST-evaluate a command (constant propagation, PowerShell, jail, supply-chain)
  fencectl exec [--sandbox] [--no-net] [--redact] -- <cmd...>   Guard & execute a command (with optional OS kernel sandbox & secret redaction)
  fencectl sandbox [--workspace d] [--no-net] [--allow-host h]  Run inside OS kernel sandbox with optional domain-allowlist egress proxy
  fencectl hook <agent> [--profile p] [--workspace dir]         Native hook handler (claude|codex|gemini|antigravity|cursor|pi|opencode|generic)
  fencectl mcp-proxy [--upstream url] [--read-only] -- <cmd...> MCP firewall (stdio + HTTP/SSE): tool/response injection, sampling & rug-pulls
  fencectl diff-gate [--staged|--base ref|--stdin]              Block secrets, test tampering (.skip/@ts-ignore), and TLS regressions
  fencectl supply-chain [--verify-registry] <npm|pypi> <pkg...> Offline typosquatting + live registry check for hallucinated/new packages
  fencectl redact [--json]                                      Redact leaked API keys, tokens, DB URIs, and private keys from stdin
  fencectl watch [--once] [--interval 500ms] [--limit 12]       Live multi-agent terminal security monitor over SHA-256 audit ledger
  fencectl unlock [--session id|--all]                          Clear escalation circuit-breaker lockdown & cross-step secret taint
  fencectl lock [--verify] [--lock file] [--json|--sarif]       SHA-256 pin & verify repo AI configs, rules, hooks & skills against Rug Pulls
  fencectl policy <list|validate|test|replay> [--config path]   Profiles, monotonic validation, policy unit tests & audit log replay
  fencectl eval [--json]                                        Run built-in 295-case Red-Team Security Benchmark (TPR / FPR / latency)
  fencectl install <agent|git-hook|all> [--dir path]            One-command hook & extension installer for AI coding agents
  fencectl doctor [--deep] [--dir path] [--json]                Detect 12 AI ecosystems; --deep audits global configs with 0-100 score
  fencectl audit [--limit 20] [--json]                          Inspect tamper-evident SHA-256 hash-chained audit ledger
  fencectl attest [--out file] [--verify file]                  Generate or offline-verify Ed25519 signed audit attestations
  fencectl verify                                               Cryptographically verify audit ledger integrity
  fencectl init [--force]                                       Create starter .fencectl.yaml policy
  fencectl version
`, Version)
}
