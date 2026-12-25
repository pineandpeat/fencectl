package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/redact"
)

// Version is overridden at build time via -ldflags.
var Version = "1.3.1"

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
	case "secret":
		return runSecret(args[1:])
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
	case "uninstall":
		return runUninstall(args[1:])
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

func loadRuntime(cfgPath, workspaceOverride, profileOverride string) (*policy.Engine, *audit.Ledger, error) {
	return loadRuntimeWithRole(cfgPath, workspaceOverride, profileOverride, "")
}

func loadRuntimeWithRole(cfgPath, workspaceOverride, profileOverride, roleOverride string) (*policy.Engine, *audit.Ledger, error) {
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
	if strings.TrimSpace(roleOverride) != "" {
		cfg.Role = roleOverride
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

func sanitizeDecisionForOutput(dec policy.Decision) policy.Decision {
	out := dec
	out.Command = redact.Text(dec.Command).Text
	if len(dec.Findings) > 0 {
		out.Findings = make([]policy.Finding, len(dec.Findings))
		for i, f := range dec.Findings {
			f.Reason = redact.Text(f.Reason).Text
			f.Command = redact.Text(f.Command).Text
			f.File = redact.Text(f.File).Text
			out.Findings[i] = f
		}
	}
	return out
}

func printDecision(w io.Writer, dec policy.Decision, elapsedMs int64) {
	safe := sanitizeDecisionForOutput(dec)
	fmt.Fprintf(w, "[%s] parsed=%d commands (%dms)\n", strings.ToUpper(string(safe.Action)), safe.Parsed, elapsedMs)
	for _, f := range safe.Findings {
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
  fencectl check [--profile p] [--role r] [--shadow] <cmd>      AST-evaluate a command (constant propagation, PowerShell, jail, roles)
  fencectl exec [--sandbox] [--role r] [--secret-broker] -- cmd Guard & execute a command (OS sandbox, least-privilege role, secret broker)
  fencectl sandbox [--workspace d] [--no-net] [--allow-host h]  OS kernel sandbox (macOS Seatbelt, Linux bwrap/Landlock+seccomp, Windows Job)
  fencectl secret <set|list|rm> [--env VAR --host domain]       Manage AES-256-GCM encrypted domain-bound secrets for Zero-Secret Broker
  fencectl hook <agent> [--profile p] [--role r] [--shadow]     Native hook handler (claude|codex|gemini|antigravity|cursor|pi|opencode|generic)
  fencectl mcp-proxy [--sandbox] [--no-net] [--upstream url]    MCP firewall + OS sandbox (stdio + HTTP/SSE): injection, sampling & rug-pulls
  fencectl diff-gate [--staged|--base ref|--stdin]              Block secrets, test tampering (.skip/@ts-ignore), and TLS regressions
  fencectl supply-chain [--verify-registry] <npm|pypi> <pkg...> Offline typosquatting + live registry check for hallucinated/new packages
  fencectl redact [--json]                                      Redact leaked API keys, tokens, DB URIs, and private keys from stdin
  fencectl watch [--once] [--interval 500ms] [--limit 12]       Live multi-agent terminal security monitor over SHA-256 audit ledger
  fencectl unlock [--session id|--all]                          Clear escalation circuit-breaker lockdown & cross-step secret taint
  fencectl lock [--verify] [--lock file] [--json|--sarif]       SHA-256 pin & verify repo AI configs, rules, hooks & skills against Rug Pulls
  fencectl policy <list|validate|test|replay> [--config path]   Profiles, monotonic validation, policy unit tests & audit log replay
  fencectl eval [--json]                                        Run built-in Red-Team Security Benchmark (TPR / FPR / latency)
  fencectl install <agent|git-hook|all> [--dir d] [--global] [--shadow]  Install hooks (lossless git-hook chaining, optional --shadow observe)
  fencectl uninstall <agent|git-hook|all> [--dir d] [--global]           Remove fencectl hooks & restore backed-up git pre-commit hook
  fencectl doctor [--deep] [--verify] [--dir path] [--json]              Audit 12 AI ecosystems (unconfigured/misconfigured/configured/verified)
  fencectl audit [--limit 20] [--json]                          Inspect tamper-evident SHA-256 hash-chained audit ledger
  fencectl attest [--out file] [--verify file]                  Generate or offline-verify Ed25519 signed audit attestations
  fencectl verify                                               Cryptographically verify audit ledger integrity
  fencectl init [--force]                                       Create starter .fencectl.yaml policy
  fencectl version
`, Version)
}
