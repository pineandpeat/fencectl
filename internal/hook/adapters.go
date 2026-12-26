package hook

import (
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/probe"
	"github.com/pineandpeat/fencectl/internal/state"
	"github.com/pineandpeat/fencectl/internal/strictjson"
)

// GenericEvent accepts the union of JSON hook schemas emitted by Claude Code,
// Codex CLI, Gemini CLI, Antigravity, Cursor, Pi, OpenCode, and custom callers.
type GenericEvent struct {
	ConversationID string `json:"conversationId"`
	CursorSession  string `json:"conversation_id"`
	ToolCall       *struct {
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
	} `json:"toolCall"`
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

	shadow := engine != nil && engine.Config().IsShadow()
	reject := func(reason string) int {
		dec := invalidEvent(reason)
		effect := policy.Resolve(dec.Action, false, shadow)
		if ledger != nil {
			ledger.Record(stderr, "hook:"+dialect+":invalid", dec, 0, nil, effect)
		}
		return respond(dialect, stdout, stderr, dec, effect)
	}
	const maxPayload = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(r, maxPayload+1))
	if err != nil || len(raw) > maxPayload {
		return reject("event unreadable or larger than 8 MiB")
	}
	// Do not let the JSON decoder silently select the last of two commands.
	if _, err := strictjson.Decode(raw); err != nil {
		return reject("ambiguous or invalid JSON event")
	}
	var ev GenericEvent
	if json.Unmarshal(raw, &ev) != nil {
		return reject("invalid JSON event")
	}
	toolName := ev.resolvedTool()
	args := ev.resolvedArgs()
	sessionID := strings.TrimSpace(ev.SessionID)
	if dialect == "antigravity" && ev.ToolCall != nil {
		toolName = strings.TrimSpace(ev.ToolCall.Name)
		args = ev.ToolCall.Args
		sessionID = ev.ConversationID
	}
	if dialect == "cursor" && sessionID == "" {
		sessionID = ev.CursorSession
	}
	if toolName == "" || toolName == "unknown" {
		return reject("missing tool name")
	}
	if engine == nil {
		return reject("no policy engine")
	}
	var dec policy.Decision
	var cmdStr, probePath string
	toolLower := strings.ToLower(toolName)
	isShell := toolLower == "bash" || toolLower == "shell" || toolLower == "terminal" ||
		toolLower == "run_command" || toolLower == "run_shell_command" || toolLower == "exec" || toolLower == "shell_command"
	isApplyPatch := toolLower == "apply_patch" || toolLower == "apply_diff"
	switch {
	case isShell:
		cmdStr = extractFirstString(args, "command", "CommandLine", "cmd", "script", "input")
		if strings.TrimSpace(cmdStr) == "" {
			return reject("missing shell command")
		}
		dec = engine.EvaluateCommand(cmdStr)
		if bypassFindings := policy.CheckSandboxDisableArgs(toolName, args); len(bypassFindings) > 0 {
			for _, bf := range bypassFindings {
				dec.Findings = append(dec.Findings, bf)
				dec.Action = policy.MaxAction(dec.Action, bf.Action)
			}
		}
	case isApplyPatch:
		dec = evaluateApplyPatch(engine, toolName, args)
		if dialect == "codex" && toolName == "apply_patch" {
			if paths := extractApplyPatchPaths(extractFirstString(args, "command", "patch", "input", "diff")); len(paths) == 1 {
				probePath = paths[0]
			}
		}
	default:
		dec = engine.EvaluateToolCall(toolName, args)
		if dialect == "claude" && toolName == "Write" {
			probePath, _ = args["file_path"].(string)
		}
		if dialect == "pi" && toolName == "write" {
			probePath, _ = args["path"].(string)
		}
	}

	if !shadow {
		isMutating, isEgress, touchedSecret, secretSource := classifyHookAction(toolLower, cmdStr, args, dec)
		if isApplyPatch {
			isMutating = true
		}
		if store != nil && sessionID != "" {
			dec = store.EvaluateAndRecord(sessionID, dec, isMutating, isEgress, touchedSecret, secretSource, time.Now())
		}
	}

	disposition := policy.Resolve(dec.Action, dialect == "claude", shadow)
	if ledger != nil {
		source := "hook:" + dialect + ":" + toolName
		if shadow {
			source = "hook:shadow:" + dialect + ":" + toolName
		}
		tag := probe.Receipt(probePath, sessionID, engine.Config())
		ledger.WithProbe(tag).Record(stderr, source, dec, 0, nil, disposition)
	}

	return respond(dialect, stdout, stderr, dec, disposition)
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

var (
	hookMutatingCmdTokens = []string{"rm ", "mv ", "cp ", "chmod ", "chown ", "tee ", "sed -i", "git commit", "git push", "git reset", "git clean", " >", ">>"}
	hookEgressCmdTokens   = []string{"curl", "wget", "nc ", "ncat", "netcat", "socat", "scp ", "rsync ", "ssh ", "git push", "npm publish", "cargo publish", "twine upload", "dig ", "nslookup ", "/dev/tcp/", "/dev/udp/"}
)

func classifyHookAction(toolLower, cmdStr string, args map[string]any, dec policy.Decision) (isMutating, isEgress, touchedSecret bool, secretSource string) {
	if strings.Contains(toolLower, "write") || strings.Contains(toolLower, "edit") || strings.Contains(toolLower, "replace") || strings.Contains(toolLower, "delete") || strings.Contains(toolLower, "patch") || strings.Contains(toolLower, "create") || strings.Contains(toolLower, "remove") || strings.Contains(toolLower, "move") {
		isMutating = true
	}
	if strings.Contains(toolLower, "fetch") || strings.Contains(toolLower, "http") || strings.Contains(toolLower, "web") || strings.Contains(toolLower, "browse") || strings.Contains(toolLower, "mcp") {
		isEgress = true
	}

	if cmdStr != "" {
		lowerCmd := strings.ToLower(cmdStr)
		for _, tok := range hookMutatingCmdTokens {
			if strings.Contains(lowerCmd, tok) {
				isMutating = true
				break
			}
		}
		for _, tok := range hookEgressCmdTokens {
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
		if src := findSecretArgRecursive(args); src != "" {
			touchedSecret = true
			secretSource = src
		}
	}
	return isMutating, isEgress, touchedSecret, secretSource
}

func findSecretArgRecursive(v any) string {
	switch x := v.(type) {
	case string:
		ls := strings.ToLower(x)
		if (strings.Contains(ls, ".env") && !strings.Contains(ls, ".env.example") && !strings.Contains(ls, ".env.sample") && !strings.Contains(ls, ".env.template")) ||
			strings.Contains(ls, ".ssh/") || strings.Contains(ls, ".aws/credentials") ||
			strings.Contains(ls, "id_rsa") || strings.Contains(ls, "id_ed25519") ||
			strings.Contains(ls, ".netrc") || strings.Contains(ls, ".git-credentials") ||
			strings.Contains(ls, ".docker/config.json") || strings.Contains(ls, ".kube/config") {
			return "sensitive-path"
		}
	case []any:
		for _, item := range x {
			if hit := findSecretArgRecursive(item); hit != "" {
				return hit
			}
		}
	case map[string]any:
		for _, item := range x {
			if hit := findSecretArgRecursive(item); hit != "" {
				return hit
			}
		}
	}
	return ""
}

// evaluateApplyPatch extracts every target file path from Codex's `apply_patch` / unified diff
// payloads (`*** Add File:`, `*** Update File:`, `*** Delete File:`, `*** Move to:`, `+++ b/`)
// and evaluates each target through the full Write tool-guard & role policy engine.
func evaluateApplyPatch(engine *policy.Engine, toolName string, args map[string]any) policy.Decision {
	dec := engine.EvaluateToolCall(toolName, args)
	patchText := extractFirstString(args, "command", "patch", "input", "diff", "content", "raw")
	if patchText == "" {
		// Fall back to scanning all string arguments for patch headers.
		var parts []string
		for _, v := range args {
			if s, ok := v.(string); ok {
				parts = append(parts, s)
			}
		}
		patchText = strings.Join(parts, "\n")
	}
	paths := extractApplyPatchPaths(patchText)
	if len(paths) == 0 {
		return invalidEvent("missing patch targets")
	}
	for _, p := range paths {
		sub := engine.EvaluateToolCall("Write", map[string]any{"file_path": p})
		for _, f := range sub.Findings {
			dec.Findings = append(dec.Findings, f)
			dec.Action = policy.MaxAction(dec.Action, f.Action)
		}
	}
	return dec
}

func extractApplyPatchPaths(patchText string) []string {
	if patchText == "" {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	addPath := func(raw string) {
		p := strings.TrimSpace(raw)
		p = strings.TrimPrefix(p, "a/")
		p = strings.TrimPrefix(p, "b/")
		if p == "" || p == "/dev/null" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, line := range strings.Split(patchText, "\n") {
		trimmed := strings.TrimSpace(line)
		for _, prefix := range []string{"*** Add File:", "*** Update File:", "*** Delete File:", "*** Move to:"} {
			if strings.HasPrefix(trimmed, prefix) {
				addPath(strings.TrimPrefix(trimmed, prefix))
			}
		}
		if strings.HasPrefix(trimmed, "+++ ") {
			addPath(strings.TrimPrefix(trimmed, "+++ "))
		}
	}
	return out
}
