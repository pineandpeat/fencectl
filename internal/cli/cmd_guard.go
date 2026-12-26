package cli

import (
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

	"github.com/pineandpeat/fencectl/internal/hook"
	"github.com/pineandpeat/fencectl/internal/mcpguard"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/redact"
	"github.com/pineandpeat/fencectl/internal/sandbox"
	"github.com/pineandpeat/fencectl/internal/sarif"
	"github.com/pineandpeat/fencectl/internal/scanner"
	"github.com/pineandpeat/fencectl/internal/state"
)

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	asJSON := fs.Bool("json", false, "emit JSON output")
	asSARIF := fs.Bool("sarif", false, "emit SARIF 2.1.0 output")
	if len(args) > 1 && !strings.HasPrefix(args[0], "-") {
		args = append(append([]string{}, args[1:]...), args[0])
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if fs.NArg() > 1 || (*asJSON && *asSARIF) {
		fmt.Fprintln(os.Stderr, "usage: fencectl scan [--json|--sarif] [dir]")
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
		fmt.Printf("  Coverage       : %s (selected=%d, skipped=%d)\n", report.Coverage, report.FilesSelected, report.FilesSkipped)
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

	if report.FilesSkipped > 0 {
		fmt.Fprintln(os.Stderr, "scan incomplete: selected files could not be checked")
		return 2
	}
	return findingsExitCode(report.Findings)
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	profile := fs.String("profile", "", "override policy profile (balanced|strict|ci)")
	role := fs.String("role", "", "enforce subagent least-privilege role (readonly|reviewer|coder)")
	workspace := fs.String("workspace", "", "enforce workspace_root jail boundary")
	shadow := fs.Bool("shadow", false, "observe-only shadow mode (audit findings without blocking exit code)")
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
		fmt.Fprintln(os.Stderr, "usage: fencectl check [--profile strict] [--role readonly|reviewer|coder] [--workspace dir] [--json] <shell-command>")
		return 2
	}

	engine, ledger, err := loadRuntimeWithRole(*cfgPath, *workspace, *profile, *role)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	start := time.Now()
	dec := engine.EvaluateCommand(cmdStr)
	elapsedMs := time.Since(start).Milliseconds()
	isShadow := *shadow || engine.Config().IsShadow()

	if *logAudit {
		src := "cli:check"
		if isShadow {
			src = "cli:check:shadow"
		}
		ledger.Record(os.Stderr, src, dec, elapsedMs, nil, policy.Resolve(dec.Action, false, isShadow))
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(sanitizeDecisionForOutput(dec))
	} else {
		if isShadow && dec.Action != policy.ActionAllow {
			fmt.Fprintln(os.Stderr, "[SHADOW MODE — observe only, not blocking]")
		}
		printDecision(os.Stdout, dec, elapsedMs)
	}

	if isShadow {
		return 0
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
	role := fs.String("role", "", "enforce subagent least-privilege role (readonly|reviewer|coder)")
	workspace := fs.String("workspace", "", "enforce workspace_root jail boundary")
	redactOut := fs.Bool("redact", false, "redact leaked secrets from stdout/stderr before printing")
	useSandbox := fs.Bool("sandbox", false, "run inside OS kernel sandbox (macOS Seatbelt / Linux bwrap+Landlock+seccomp / Windows Job)")
	noNet := fs.Bool("no-net", false, "block outbound network connections when --sandbox is enabled")
	noLocalhost := fs.Bool("no-localhost", false, "also block localhost sockets when --sandbox --no-net is enabled")
	var allowHosts multiStringFlag
	fs.Var(&allowHosts, "allow-host", "domain allowlist for local egress proxy inside --sandbox (repeatable, e.g. api.github.com)")
	secretBroker := fs.Bool("secret-broker", false, "inject opaque secret placeholders and swap real keys only on bound hosts inside EgressProxy")
	var secretNames multiStringFlag
	fs.Var(&secretNames, "secret", "specific vault secret name(s) to load with --secret-broker (defaults to all)")
	vaultDir := fs.String("vault-dir", "", "override encrypted vault directory (default ~/.fencectl)")
	nonInteractive := fs.Bool("non-interactive", false, "deny commands requiring confirmation")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl exec [--sandbox] [--no-net] [--profile strict] [--role readonly|reviewer|coder] [--redact] -- <command...>")
		return 2
	}

	cmdStr := strings.Join(rest, " ")
	engine, ledger, err := loadRuntimeWithRole(*cfgPath, *workspace, *profile, *role)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	dec := engine.EvaluateCommand(cmdStr)
	if code := authorizeExecution(ledger, "cli:exec", dec, *nonInteractive); code != 0 {
		return code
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
		brokerSess, bErr := loadBrokerSession(*secretBroker, *vaultDir, secretNames)
		if bErr != nil {
			fmt.Fprintf(os.Stderr, "fencectl secret-broker error: %v\n", bErr)
			return 2
		}
		sbRes, sbErr := sandbox.Run(context.Background(), sandbox.Options{
			WorkspaceRoot: ws,
			NoNet:         *noNet,
			NoLocalhost:   *noLocalhost,
			AllowHosts:    allowHosts,
			SecretBroker:  brokerSess,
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
	ledger.Record(os.Stderr, source, dec, elapsedMs, &exitCode, policy.Proceed)
	return exitCode
}

func runSandbox(args []string) int {
	fs := flag.NewFlagSet("sandbox", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	profile := fs.String("profile", "", "override policy profile (balanced|strict|ci)")
	role := fs.String("role", "", "enforce subagent least-privilege role (readonly|reviewer|coder)")
	workspace := fs.String("workspace", "", "workspace root allowed for writes (defaults to cwd)")
	noNet := fs.Bool("no-net", false, "block outbound network sockets (allow loopback/unix only)")
	noLocalhost := fs.Bool("no-localhost", false, "also block localhost sockets when --no-net is enabled")
	var allowHosts multiStringFlag
	fs.Var(&allowHosts, "allow-host", "domain allowlist for local HTTP/HTTPS CONNECT egress proxy (repeatable, e.g. *.npmjs.org)")
	secretBroker := fs.Bool("secret-broker", false, "inject opaque secret placeholders and swap real keys only on bound hosts inside EgressProxy")
	var secretNames multiStringFlag
	fs.Var(&secretNames, "secret", "specific vault secret name(s) to load with --secret-broker (defaults to all)")
	vaultDir := fs.String("vault-dir", "", "override encrypted vault directory (default ~/.fencectl)")
	redactOut := fs.Bool("redact", false, "redact leaked secrets from stdout/stderr")
	nonInteractive := fs.Bool("non-interactive", false, "stop if a command requires human confirmation")
	skipAST := fs.Bool("skip-ast", false, "skip pre-execution AST check and enforce OS kernel sandbox only")
	printProf := fs.Bool("print-profile", false, "print generated OS sandbox profile and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	engine, ledger, err := loadRuntimeWithRole(*cfgPath, *workspace, *profile, *role)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	ws := engine.Config().WorkspaceRoot
	if strings.TrimSpace(*workspace) != "" {
		ws = *workspace
	}
	brokerSess, bErr := loadBrokerSession(*secretBroker, *vaultDir, secretNames)
	if bErr != nil {
		fmt.Fprintf(os.Stderr, "fencectl secret-broker error: %v\n", bErr)
		return 2
	}
	opts := sandbox.Options{
		WorkspaceRoot: ws,
		NoNet:         *noNet,
		NoLocalhost:   *noLocalhost,
		AllowHosts:    allowHosts,
		SecretBroker:  brokerSess,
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
		if code := authorizeExecution(ledger, "cli:sandbox", dec, *nonInteractive); code != 0 {
			return code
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
	ledger.Record(os.Stderr, "cli:sandbox:"+res.Backend, dec, elapsedMs, &exitCode, policy.Proceed)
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

func runHook(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl hook <claude|codex|gemini|antigravity|cursor|pi|opencode|generic> [--profile strict] [--workspace dir] [--stateless]")
		return 2
	}
	agent := args[0]
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	profile := fs.String("profile", "", "override policy profile (balanced|strict|ci)")
	role := fs.String("role", "", "enforce subagent least-privilege role (readonly|reviewer|coder)")
	workspace := fs.String("workspace", "", "enforce workspace_root jail boundary")
	statePath := fs.String("state", "", "override path to stateful defense store")
	stateless := fs.Bool("stateless", false, "disable cross-step circuit-breaker and secret taint tracking")
	shadow := fs.Bool("shadow", false, "observe-only shadow mode (audit findings to ledger without blocking tool execution)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	engine, ledger, err := loadRuntimeWithRole(*cfgPath, *workspace, *profile, *role)
	if err != nil {
		return hook.ConfigurationError(agent, os.Stdout, os.Stderr, *shadow)
	}
	if *shadow {
		engine.Config().Mode = "shadow"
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
	role := fs.String("role", "", "enforce subagent least-privilege role (readonly|reviewer|coder)")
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
	useSandbox := fs.Bool("sandbox", false, "run local stdio upstream MCP server inside OS kernel sandbox (Seatbelt / bwrap+Landlock+seccomp / Windows Job)")
	noNet := fs.Bool("no-net", false, "block outbound network sockets for sandboxed MCP server (requires --sandbox)")
	noLocalhost := fs.Bool("no-localhost", false, "also block localhost sockets for sandboxed MCP server (requires --sandbox --no-net)")
	var allowHosts multiStringFlag
	fs.Var(&allowHosts, "allow-host", "domain allowlist for egress proxy inside sandboxed MCP server (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*strictConfirm {
		fmt.Fprintln(os.Stderr, "fencectl: unattended MCP calls require --strict-confirm")
		return 2
	}
	upstream := fs.Args()
	if strings.TrimSpace(*upstreamURL) == "" && len(upstream) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl mcp-proxy [--sandbox] [--role readonly|reviewer|coder] [--no-net] [--allow-host h] [--upstream https://...] -- <upstream-mcp-cmd...>")
		return 2
	}

	engine, ledger, err := loadRuntimeWithRole(*cfgPath, *workspace, *profile, *role)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	effectiveReadOnly := *readOnly || engine.Config().Role == "readonly" || engine.Config().Role == "reviewer"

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
		ReadOnly:         effectiveReadOnly,
		AllowSampling:    *allowSampling,
		AllowElicitation: *allowElicitation,
		MaxResponseBytes: *maxRespBytes,
	}
	if *useSandbox {
		ws := engine.Config().WorkspaceRoot
		if strings.TrimSpace(*workspace) != "" {
			ws = *workspace
		}
		p.Sandbox = &sandbox.Options{
			WorkspaceRoot: ws,
			NoNet:         *noNet,
			NoLocalhost:   *noLocalhost,
			AllowHosts:    allowHosts,
		}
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
