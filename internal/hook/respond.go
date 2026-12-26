package hook

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func invalidEvent(reason string) policy.Decision {
	return policy.Decision{Action: policy.ActionDeny, Findings: []policy.Finding{{
		RuleID: "hook/invalid-event", Severity: policy.SeverityHigh, Action: policy.ActionDeny, Title: reason,
	}}}
}

// ConfigurationError emits a response in the host's format even when policy
// loading failed. Some hosts continue after a nonzero process exit.
func ConfigurationError(agent string, stdout, stderr io.Writer, shadow bool) int {
	dec := invalidEvent("invalid policy configuration")
	dec.Findings[0].RuleID = "hook/config-error"
	return respond(strings.ToLower(strings.TrimSpace(agent)), stdout, stderr, dec, policy.Resolve(dec.Action, false, shadow))
}

// Keep input-derived values out of hook responses, since hosts can persist
// responses in transcripts or return them to a model.
func decisionReason(dec policy.Decision) string {
	ids := make([]string, 0, len(dec.Findings))
	for _, f := range dec.Findings {
		ids = append(ids, f.RuleID)
		if len(ids) == 6 {
			break
		}
	}
	reason := "fencectl: " + string(dec.Action)
	if len(ids) > 0 {
		reason += " (" + strings.Join(ids, ", ") + ")"
	}
	return reason
}

// Host formats are deliberately explicit. An allow leaves the client's
// remaining permission checks in control.
func respond(dialect string, stdout, stderr io.Writer, dec policy.Decision, effect policy.Disposition) int {
	safe := dec.ForOutput()
	reason := decisionReason(safe)
	if effect == policy.Observe && dec.Action != policy.ActionAllow {
		fmt.Fprintf(stderr, "[SHADOW %s] %s\n", strings.ToUpper(string(dec.Action)), reason)
	}
	block := effect == policy.Block
	enc := json.NewEncoder(stdout)
	switch dialect {
	case "claude":
		if block || effect == policy.RequestApproval {
			permission := "ask"
			if block {
				permission = "deny"
			}
			_ = enc.Encode(ClaudeOutput{HookSpecificOutput: &ClaudeHookSpecific{
				HookEventName: "PreToolUse", PermissionDecision: permission, PermissionDecisionReason: reason,
			}})
		}
	case "codex", "gemini":
		if block {
			fmt.Fprintln(stderr, reason)
			return 2
		}
		if dialect == "gemini" {
			_ = enc.Encode(struct{}{})
		}
	case "cursor":
		response := map[string]string{"permission": "allow"}
		if block {
			response = map[string]string{"permission": "deny", "user_message": reason, "agent_message": reason}
		}
		_ = enc.Encode(response)
	case "antigravity":
		response := map[string]string{"decision": "allow"}
		if block {
			response = map[string]string{"decision": "deny", "reason": reason}
		}
		_ = enc.Encode(response)
	case "pi":
		action := dec.Action
		if effect == policy.Observe {
			action = policy.ActionAllow
			reason = "[shadow] " + reason
		}
		_ = enc.Encode(PiOutput{Block: block, Reason: reason, Terminate: block && action == policy.ActionDeny, Action: string(action)})
	default:
		if effect == policy.Observe {
			safe.Action = policy.ActionAllow
		}
		_ = enc.Encode(safe)
		if block {
			fmt.Fprintln(stderr, reason)
			return 2
		}
	}
	return 0
}
