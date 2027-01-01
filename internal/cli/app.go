package cli

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
)

// Version identifies the CLI in reports and command output. Archives set
// it at link time. Go installs carry the module version in the binary.
var Version string

func init() {
	if Version != "" {
		return
	}
	Version = "dev"
	if info, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(info.Main.Version, "v") {
		Version = strings.TrimPrefix(info.Main.Version, "v")
	}
}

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
# Examples: https://github.com/pineandpeat/fencectl/tree/main/examples
apiVersion: fencectl/v1
version: 1
profile: balanced # balanced | strict | ci
default_action: allow
fail_closed: true
lock_file_path: .fencectl.lock

# Optional check for recognized writes outside this directory
# workspace_root: "."

# Optional read-only agent checks with one-file operator review
# review_edits: true

protected_paths:
  # Environment files are protected by default. To also block new example templates, add
  # - .env.example
  - ~/.ssh
  - ~/.aws
  - ~/.gnupg
  - ~/.npmrc
  - ~/.netrc
  - .github/workflows
  - .claude/settings.json
  - .codex/hooks.json
  - .gemini/settings.json
  - .gemini/config/hooks.json
  - .agents/hooks.json
  - .cursor/hooks.json
  - .pi/extensions
  - .pi/agent/extensions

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

// parseOptions is for commands that take only flags. A stray path must
// never make verification silently fall back to a different input.
func parseOptions(fs *flag.FlagSet, args []string) bool {
	if fs.Parse(args) != nil {
		return false
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(fs.Output(), "%s: unexpected positional argument, use --help for supported flags\n", fs.Name())
		return false
	}
	return true
}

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
	case "review":
		return runReview(args[1:])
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
	return loadRuntimeAt(".", cfgPath, runtimeOverrides{workspace: workspaceOverride, profile: profileOverride, role: roleOverride})
}

type runtimeOverrides struct {
	workspace, profile, role string
}

func loadRuntimeAt(dir, cfgPath string, overrides runtimeOverrides) (*policy.Engine, *audit.Ledger, error) {
	return loadRuntimeReporting(dir, cfgPath, overrides, func(a policy.DowngradeAttempt) {
		fmt.Fprintf(os.Stderr, "fencectl warning [monotonic-policy/%s]: %s\n", a.Field, a.Detail)
	})
}

func loadRuntimeReporting(dir, cfgPath string, overrides runtimeOverrides, warn func(policy.DowngradeAttempt)) (*policy.Engine, *audit.Ledger, error) {
	cfg, attempts, err := policy.LoadEffectiveConfigAt(dir, "", cfgPath)
	if err != nil {
		return nil, nil, err
	}
	for _, a := range attempts {
		warn(a)
	}
	if err := cfg.Constrain(overrides.workspace, overrides.profile, overrides.role); err != nil {
		return nil, nil, err
	}
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		return nil, nil, err
	}
	ledger := audit.Open(cfg.AuditLogPath)
	if os.Getenv("FENCECTL_AUDIT_COMMANDS") == "redacted" {
		ledger = audit.OpenForReplay(cfg.AuditLogPath)
	}
	return engine, ledger, nil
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

func sanitizeDecisionForOutput(dec policy.Decision) policy.Decision { return dec.ForOutput() }

func printDecision(w io.Writer, dec policy.Decision, elapsedMs int64) {
	safe := sanitizeDecisionForOutput(dec)
	fmt.Fprintf(w, "[%s] parsed=%d commands (%dms)\n", strings.ToUpper(string(safe.Action)), safe.Parsed, elapsedMs)
	for _, f := range safe.Findings {
		fmt.Fprintf(w, "  - (%s/%s) %s\n", f.RuleID, f.Severity, f.Title)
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

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `fencectl %s — local checks for coding agent tools, Git changes and MCP calls

Try a decision without running the quoted command
  fencectl check --role readonly "git status"
  fencectl check --role readonly "touch notes.md"
  Built-in enforcing policy: allow (0), then deny (10). No file is created.

Inspect a project
  scan [--json|--sarif] [dir]                    Check selected files and report coverage
  check [--role r] [--json] [--audit] cmd        Evaluate command text without running it
  init [--force]                                 Create a sample .fencectl.yaml
  policy <list|validate|test|replay>              Validate policy or replay retained commands
  supply-chain [--verify-registry] npm|pypi pkg Check package names, optionally query a registry
  eval [--json]                                  Run the bundled regression cases

Configure and verify hooks
  install <target> [--global] [--dry-run] [--shadow]
  uninstall <target> [--global] [--dry-run]
  Targets: claude, codex, pi, gemini, antigravity, cursor, git-hook, all
  Git hooks enforce at project scope only. Shadow observes agent events.
  doctor [--dir path] [--json]                   Inspect effective policy, hooks and trust requirements
  doctor --deep [--json]                         Inspect selected user configuration files
  doctor --verify [--json]                       Check example hook messages in process (protocol only)
  doctor --live <claude|codex|pi> [--json]        Pair two manual test writes in one session
  doctor --live <claude|codex|pi> --readonly [--json]
                                                 Verify a read and a blocked write under role readonly
  hook <agent> [--shadow]                        Handle one tool event received on stdin

Control an operation
  review [--json | --apply] --from draft target  Preview one replacement, require terminal consent to apply
  exec [--sandbox] [--role r] -- cmd args        Check a command and run it if authorized
  sandbox [--no-net] -- cmd args                 Apply OS controls (Windows: process limits only)
  secret <set|list|rm>                           Manage local secrets for selected broker requests
  mcp-proxy [--read-only] -- cmd args            Check one stdio MCP connection
  mcp-proxy --upstream url                       Run the HTTP/SSE proxy
  diff-gate [--staged|--base ref|--stdin]        Inspect a patch
  lock [--verify [--staged]]                     Record or compare selected repository files

Review local records
  audit [--limit n] [--json]                     Show metadata and decision totals
  verify                                         Check the ledger sequence and hashes
  attest [--out file|--verify file]              Sign or verify an audit snapshot
  watch [--once]                                 Display recent events and session alerts
  unlock --session id | --all                    Clear one session or explicitly clear all
  redact [--json]                                Mask recognized secret formats on stdin
  version

Roles and tool checks cover recognized operations. They do not isolate processes.
Verify a live session before relying on a hook. Shadow mode permits actions.
Guide and recovery: https://github.com/pineandpeat/fencectl/blob/main/docs/GUIDE.md
`, Version)
}
