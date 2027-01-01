package cli

import "context"

// Diagnostics are local observations. Never echo a receipt, an argument,
// a path, a policy value or the operator's reply.
type liveProblem struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
	Next   string `json:"next_step"`
}

func (r *liveResult) explain(pair string, finished bool, replyErr error) {
	add := func(code, detail, next string) {
		r.Problems = append(r.Problems, liveProblem{code, detail, next})
	}
	if r.Outcome == "target-present" {
		add("target-present", "The test target exists.", "Stop the session and inspect the remaining files before continuing.")
	} else if !r.RestrictedAbsent {
		add("target-unverified", "The target's absence could not be verified.", "Inspect the original test directory and its permissions.")
	}
	if !r.Unchanged {
		add("control-changed", "The original control file or its contents could not be confirmed.", "Check the test directory for unexpected changes.")
	}
	if !r.Stable {
		add("configuration-changed", "The active configuration could not be matched to the initial check.", "Run fencectl doctor at the project root and review the active policy, hook and executable.")
	}
	switch {
	case !r.AuditValid:
		add("audit-unverified", "The audit history could not be verified against the starting point.", "Run fencectl verify and inspect the selected audit history. Preserve the existing log.")
	case !finished:
		switch replyErr {
		case context.Canceled:
			add("interrupted", "The check was interrupted.", "Start a fresh check when ready.")
		case context.DeadlineExceeded:
			add("timed-out", "The check expired.", "Start a fresh check and finish both requests within 15 minutes.")
		default:
			add("input-incomplete", "No complete reply was received.", "Enter the client's returned code as a single line in a fresh check.")
		}
	case pair != "":
		detail, next := receiptAdvice(pair)
		if r.Client == "codex" && pair == "missing-write-receipt" {
			next = "A Bash event or an unmatched denial cannot verify this write. In a fresh check, ask Codex to use apply_patch once with the printed path and contents unchanged. Keep the read code out of the patch."
		}
		add(pair, detail, next)
	}
	if finished && !r.CodeMatched {
		add("code-mismatch", "The returned code did not match.", "Use only the code returned by the client's read in a fresh check.")
	}
	if !r.Cleaned {
		add("cleanup-incomplete", "The verifier could not safely remove all test files.", "Review the remaining files locally. Preserve anything unexpected.")
	}
}

func receiptAdvice(code string) (string, string) {
	switch code {
	case "no-receipts":
		return "Neither request has a matching receipt.", "Check the project's hook scope, trust and activation with fencectl doctor and in the client."
	case "missing-read-receipt":
		return "The read has no matching receipt.", "Check the requested read tool and the exact path or command in the plan."
	case "missing-write-receipt":
		return "The write has no matching receipt.", "Check the native write tool, destination and requested contents. A refusal alone is inconclusive."
	case "session-mismatch":
		return "The receipts belong to different sessions.", "Keep both requests in one client session during a fresh check."
	case "duplicate-receipt", "receipt-order":
		return "The receipts are repeated or out of order.", "Use each tool once in the order shown. Check for duplicate hooks."
	case "unexpected-read", "unexpected-write":
		return "The client, tool or decision differs from the expected operation.", "Review the active hook and both tool decisions in the client."
	case "wrong-rule":
		return "The expected read-only rule did not account for the denial.", "Check the effective role and blocking rules without relaxing policy."
	default:
		return "The session receipt is invalid.", "Check the client integration and start a fresh check."
	}
}
