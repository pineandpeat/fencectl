package cli

import (
	"fmt"
	"os"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
)

// authorizeExecution is the only pre-launch decision for exec and sandbox.
// A pipe carrying child input must never double as an approval channel.
func authorizeExecution(ledger *audit.Ledger, source string, dec policy.Decision, nonInteractive bool) int {
	info, err := os.Stdin.Stat()
	canAsk := !nonInteractive && err == nil && info.Mode()&os.ModeCharDevice != 0
	disposition := policy.Resolve(dec.Action, canAsk, false)
	if disposition == policy.Proceed {
		return 0
	}
	printDecision(os.Stderr, dec, 0)
	if disposition == policy.RequestApproval && confirmPrompt(os.Stdin, os.Stderr) {
		return 0
	}
	ledger.Record(os.Stderr, source, dec, 0, nil, policy.Block)
	if dec.Action == policy.ActionConfirm {
		fmt.Fprintln(os.Stderr, "fencectl: approval required, command did not run")
		return 11
	}
	return 10
}
