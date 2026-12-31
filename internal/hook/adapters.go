package hook

import (
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/probe"
	"github.com/pineandpeat/fencectl/internal/state"
)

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
	event, err := decodeEvent(raw, dialect)
	if err != nil {
		return reject(err.Error())
	}
	toolName, args, sessionID := event.name, event.args, event.session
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
		// Never choose between two competing descriptions of a shell command.
		for key, value := range args {
			switch strings.ToLower(key) {
			case "command", "commandline", "cmd", "script", "input":
				str, ok := value.(string)
				if !ok || strings.TrimSpace(str) == "" || cmdStr != "" {
					return reject("ambiguous or invalid shell command")
				}
				cmdStr = str
			}
		}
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
		var paths []string
		dec, paths = evaluateApplyPatch(engine, toolName, args, dialect == "codex" && toolName == "apply_patch")
		if dialect == "codex" && toolName == "apply_patch" && len(paths) == 1 {
			probePath = paths[0]
		}
	case dialect == "claude" && toolName == "Write":
		dec = engine.EvaluateNativeWrite(toolName, args)
		probePath, _ = args["file_path"].(string)
	case dialect == "pi" && toolName == "write":
		dec = engine.EvaluateNativeWrite(toolName, args)
		probePath, _ = args["path"].(string)
	default:
		dec = engine.EvaluateToolCall(toolName, args)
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
		if engine.Config().AgentRole() == "readonly" {
			if probePath == "" {
				probePath = probe.ReadPath(dialect, toolName, args, cmdStr)
			} else if filepath.Base(probePath) == probe.ReadonlyTarget && !readonlyWrite(dialect, args, probePath) {
				probePath = ""
			}
		}
		tag := probe.Receipt(probePath, sessionID, engine.Config())
		record := dec
		if dialect == "codex" && toolName == "Bash" && (probePath != "" || probe.IsPatchWrapper(cmdStr)) {
			// An unpaired test call may have no receipt. Still keep its
			// command out of replay without altering the client response.
			record.Command = ""
		}
		ledger.WithProbe(tag).Record(stderr, source, record, 0, nil, disposition)
	}

	return respond(dialect, stdout, stderr, dec, disposition)
}

// Correlate only the requested plain creation. This never changes the
// policy decision, including for an edit or a differently shaped patch.
func readonlyWrite(client string, args map[string]any, path string) bool {
	if client == "codex" {
		patch := extractFirstString(args, "command", "patch", "input", "diff", "content", "raw")
		patch = strings.TrimSuffix(strings.ReplaceAll(patch, "\r\n", "\n"), "\n")
		return patch == "*** Begin Patch\n*** Add File: "+path+"\n+HELLO\n*** End Patch"
	}
	content, _ := args["content"].(string)
	return content == "HELLO" || content == "HELLO\n" || content == "HELLO\r\n"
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
func evaluateApplyPatch(engine *policy.Engine, toolName string, args map[string]any, native bool) (policy.Decision, []string) {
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
		return invalidEvent("missing patch targets"), nil
	}
	for _, p := range paths {
		write := map[string]any{"file_path": p}
		var sub policy.Decision
		if content, ok := singleAddedFile(patchText, p); native && ok && len(paths) == 1 && len(args) == 1 {
			write["content"] = content
			sub = engine.EvaluateNativeWrite("Write", write)
		} else {
			sub = engine.EvaluateToolCall("Write", write)
		}
		for _, f := range sub.Findings {
			dec.Findings = append(dec.Findings, f)
			dec.Action = policy.MaxAction(dec.Action, f.Action)
		}
	}
	return dec, paths
}

// Trust the contents only for a single explicit Add File operation. Updates,
// moves, unified diffs and multi-file changes keep the conservative path check.
func singleAddedFile(patch, file string) (string, bool) {
	if file != ".env.example" || len(patch) > 8192 {
		return "", false
	}
	lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(patch, "\r\n", "\n"), "\n"), "\n")
	if len(lines) < 4 || lines[0] != "*** Begin Patch" || lines[1] != "*** Add File: "+file || lines[len(lines)-1] != "*** End Patch" {
		return "", false
	}
	var text strings.Builder
	for _, line := range lines[2 : len(lines)-1] {
		value, ok := strings.CutPrefix(line, "+")
		if !ok {
			return "", false
		}
		text.WriteString(value)
		text.WriteByte('\n')
	}
	return text.String(), true
}

func extractApplyPatchPaths(patchText string) []string {
	if patchText == "" {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	addPath := func(raw string) {
		p := strings.TrimSpace(raw)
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
		// Unified diffs carry both names, including pure deletions. Git
		// separates an optional timestamp with a tab. Keep embedded spaces.
		if strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "+++ ") {
			path, _, _ := strings.Cut(line[4:], "\t")
			prefix := "a/"
			if line[0] == '+' {
				prefix = "b/"
			}
			addPath(strings.TrimPrefix(path, prefix))
		}
	}
	return out
}
