package hook

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/state"
)

// GenericEvent accepts the union of JSON hook schemas emitted by Claude Code,
// Codex CLI, Gemini CLI, Antigravity, Cursor, Pi, OpenCode, and custom callers.
type GenericEvent struct {
	SessionID string         `json:"session_id,omitempty"`
	ToolName  string         `json:"tool_name,omitempty"`
	Tool      string         `json:"tool,omitempty"`
	ToolCamel string         `json:"toolName,omitempty"`
	ToolInput map[string]any `json:"tool_input,omitempty"`
	Arguments map[string]any `json:"arguments,omitempty"`
	Input     map[string]any `json:"input,omitempty"`
	Command   string         `json:"command,omitempty"`
}

func (g GenericEvent) resolvedTool() string {
	for _, s := range []string{g.ToolName, g.ToolCamel, g.Tool} {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	if g.Command != "" {
		return "bash"
	}
	return "unknown"
}

func (g GenericEvent) resolvedArgs() map[string]any {
	if len(g.ToolInput) > 0 {
		return g.ToolInput
	}
	if len(g.Input) > 0 {
		return g.Input
	}
	if len(g.Arguments) > 0 {
		return g.Arguments
	}
	if g.Command != "" {
		return map[string]any{"command": g.Command}
	}
	return map[string]any{}
}

// ClaudeOutput matches Claude Code's PreToolUse structured JSON output.
type ClaudeOutput struct {
	HookSpecificOutput *ClaudeHookSpecific `json:"hookSpecificOutput,omitempty"`
}

// ClaudeHookSpecific carries permissionDecision back to Claude Code.
type ClaudeHookSpecific struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}

// PiOutput matches Pi (`pi-coding-agent`) extension tool_call return shape.
type PiOutput struct {
	Block     bool   `json:"block"`
	Reason    string `json:"reason,omitempty"`
	Terminate bool   `json:"terminate,omitempty"`
	Action    string `json:"action"`
}

// Handle evaluates a hook event for the specified AI agent dialect.
// Supported dialects: claude, codex, gemini, antigravity, cursor, pi, opencode, generic.
func Handle(agent string, r io.Reader, stdout, stderr io.Writer, engine *policy.Engine, ledger *audit.Ledger) int {
	return HandleWithState(agent, r, stdout, stderr, engine, ledger, nil)
}

// HandleWithState evaluates a hook event with cross-step stateful defenses (escalation circuit-breaker,
// cross-step secret taint tracking, and blast-radius burst limiting) when store is non-nil.
func HandleWithState(agent string, r io.Reader, stdout, stderr io.Writer, engine *policy.Engine, ledger *audit.Ledger, store *state.Store) int {
	dialect := strings.ToLower(strings.TrimSpace(agent))
	if dialect == "" {
		dialect = "generic"
	}

	raw, err := io.ReadAll(r)
	if err != nil {
		return failClosed(dialect, stdout, stderr, fmt.Sprintf("fencectl: failed to read hook payload: %v", err))
	}

	var ev GenericEvent
	if err := json.Unmarshal(raw, &ev); err != nil {
		return failClosed(dialect, stdout, stderr, fmt.Sprintf("fencectl: invalid hook JSON payload (fail-closed): %v", err))
	}

	toolName := ev.resolvedTool()
	args := ev.resolvedArgs()
	sessionID := strings.TrimSpace(ev.SessionID)
	if sessionID == "" {
		sessionID = dialect + ":default"
	}

	var dec policy.Decision
	var cmdStr string
	toolLower := strings.ToLower(toolName)
	isShell := toolLower == "bash" || toolLower == "shell" || toolLower == "terminal" || toolLower == "run_command" || toolLower == "exec"
	if isShell {
		cmdStr = extractFirstString(args, "command", "CommandLine", "cmd", "script", "input")
		dec = engine.EvaluateCommand(cmdStr)
	} else {
		dec = engine.EvaluateToolCall(toolName, args)
	}

	isMutating, isEgress, touchedSecret, secretSource := classifyHookAction(toolLower, cmdStr, args, dec)
	now := time.Now()

	if store != nil {
		stateFindings := store.PreCheck(sessionID, isMutating, isEgress, now)
		if len(stateFindings) > 0 {
			dec.Findings = append(dec.Findings, stateFindings...)
			for _, f := range stateFindings {
				if f.Action == policy.ActionDeny {
					dec.Action = policy.ActionDeny
				} else if f.Action == policy.ActionConfirm && dec.Action == policy.ActionAllow {
					dec.Action = policy.ActionConfirm
				}
			}
		}
		_, _ = store.RecordOutcome(sessionID, dec, isMutating, touchedSecret, secretSource, now)
	}

	if ledger != nil {
		_, _ = ledger.Append("hook:"+dialect+":"+toolName, dec, 0, nil)
	}

	reason := formatDecisionReason(dec)

	switch dialect {
	case "claude":
		perm := "allow"
		switch dec.Action {
		case policy.ActionDeny:
			perm = "deny"
		case policy.ActionConfirm:
			perm = "ask"
		}
		_ = json.NewEncoder(stdout).Encode(ClaudeOutput{
			HookSpecificOutput: &ClaudeHookSpecific{
				HookEventName:            "PreToolUse",
				PermissionDecision:       perm,
				PermissionDecisionReason: reason,
			},
		})
		return 0

	case "pi":
		blocked := dec.Action == policy.ActionDeny || dec.Action == policy.ActionConfirm
		_ = json.NewEncoder(stdout).Encode(PiOutput{
			Block:     blocked,
			Reason:    reason,
			Terminate: dec.Action == policy.ActionDeny,
			Action:    string(dec.Action),
		})
		return 0

	default:
		// Codex CLI, Gemini CLI, Antigravity, Cursor, OpenCode, Generic:
		// Exit 0 on allow, exit 2 + stderr explanation on deny/confirm (standard BeforeTool block contract).
		if dec.Action == policy.ActionDeny || dec.Action == policy.ActionConfirm {
			fmt.Fprintln(stderr, reason)
			_ = json.NewEncoder(stdout).Encode(dec)
			return 2
		}
		_ = json.NewEncoder(stdout).Encode(dec)
		return 0
	}
}

func failClosed(dialect string, stdout, stderr io.Writer, reason string) int {
	switch dialect {
	case "claude":
		_ = json.NewEncoder(stdout).Encode(ClaudeOutput{
			HookSpecificOutput: &ClaudeHookSpecific{
				HookEventName:            "PreToolUse",
				PermissionDecision:       "deny",
				PermissionDecisionReason: reason,
			},
		})
		return 0
	case "pi":
		_ = json.NewEncoder(stdout).Encode(PiOutput{
			Block:     true,
			Reason:    reason,
			Terminate: true,
			Action:    "deny",
		})
		return 0
	default:
		fmt.Fprintln(stderr, reason)
		return 2
	}
}

func extractFirstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	for k, v := range m {
		lk := strings.ToLower(k)
		if lk == "command" || lk == "commandline" || lk == "cmd" {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

func classifyHookAction(toolLower, cmdStr string, args map[string]any, dec policy.Decision) (isMutating, isEgress, touchedSecret bool, secretSource string) {
	if strings.Contains(toolLower, "write") || strings.Contains(toolLower, "edit") || strings.Contains(toolLower, "delete") || strings.Contains(toolLower, "patch") || strings.Contains(toolLower, "create") || strings.Contains(toolLower, "remove") || strings.Contains(toolLower, "move") {
		isMutating = true
	}
	if strings.Contains(toolLower, "fetch") || strings.Contains(toolLower, "http") || strings.Contains(toolLower, "web") || strings.Contains(toolLower, "browse") || strings.Contains(toolLower, "mcp") {
		isEgress = true
	}

	lowerCmd := strings.ToLower(cmdStr)
	if cmdStr != "" {
		for _, tok := range []string{"rm ", "mv ", "cp ", "chmod ", "chown ", "tee ", "sed -i", "git commit", "git push", "git reset", "git clean", " >", ">>"} {
			if strings.Contains(lowerCmd, tok) {
				isMutating = true
				break
			}
		}
		for _, tok := range []string{"curl", "wget", "nc ", "ncat", "netcat", "socat", "scp ", "rsync ", "ssh ", "git push", "npm publish", "cargo publish", "twine upload", "dig ", "nslookup "} {
			if strings.Contains(lowerCmd, tok) {
				isEgress = true
				break
			}
		}
	}

	for _, f := range dec.Findings {
		if strings.Contains(f.RuleID, "secret") || strings.Contains(f.RuleID, "credential") {
			touchedSecret = true
			secretSource = f.RuleID
			break
		}
	}
	if !touchedSecret {
		for _, v := range args {
			if s, ok := v.(string); ok {
				ls := strings.ToLower(s)
				if (strings.Contains(ls, ".env") && !strings.Contains(ls, ".env.example") && !strings.Contains(ls, ".env.sample")) ||
					strings.Contains(ls, ".ssh/") || strings.Contains(ls, ".aws/credentials") || strings.Contains(ls, "id_rsa") || strings.Contains(ls, "id_ed25519") {
					touchedSecret = true
					secretSource = s
					break
				}
			}
		}
	}
	return isMutating, isEgress, touchedSecret, secretSource
}

func formatDecisionReason(dec policy.Decision) string {
	if len(dec.Findings) == 0 {
		return "fencectl: allowed"
	}
	parts := make([]string, 0, len(dec.Findings))
	for _, f := range dec.Findings {
		parts = append(parts, fmt.Sprintf("[%s/%s] %s: %s", f.RuleID, f.Severity, f.Title, f.Reason))
	}
	return "fencectl: " + strings.Join(parts, "; ")
}
