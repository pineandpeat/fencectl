package policy

import "strings"

// ReplayRecord represents one historical audit entry to replay against a candidate policy.
type ReplayRecord struct {
	Seq            int64
	Source         string
	Command        string
	PreviousAction Action
}

// ReplayDelta records a behavioral change when replaying a historical command against a new policy.
type ReplayDelta struct {
	Seq            int64  `json:"seq"`
	Source         string `json:"source"`
	Command        string `json:"command"`
	PreviousAction Action `json:"previous_action"`
	NewAction      Action `json:"new_action"`
	RuleIDs        string `json:"rule_ids,omitempty"`
}

// ReplayReport summarizes the impact of applying a candidate policy to historical agent activity.
type ReplayReport struct {
	TotalReplayed int           `json:"total_replayed"`
	Unchanged     int           `json:"unchanged"`
	NewlyBlocked  int           `json:"newly_blocked"`
	NewlyAllowed  int           `json:"newly_allowed"`
	Deltas        []ReplayDelta `json:"deltas,omitempty"`
}

// Replay evaluates historical audit records against engine to preview policy changes safely.
func Replay(engine *Engine, records []ReplayRecord) ReplayReport {
	rep := ReplayReport{}
	for _, r := range records {
		cmd := strings.TrimSpace(r.Command)
		if cmd == "" || strings.HasPrefix(cmd, "tool:") || strings.HasPrefix(cmd, "mcp:") {
			continue
		}
		rep.TotalReplayed++
		dec := engine.EvaluateCommand(cmd)
		if dec.Action == r.PreviousAction {
			rep.Unchanged++
			continue
		}
		wasBlocked := r.PreviousAction == ActionDeny || r.PreviousAction == ActionConfirm
		nowBlocked := dec.Action == ActionDeny || dec.Action == ActionConfirm
		if !wasBlocked && nowBlocked {
			rep.NewlyBlocked++
		} else if wasBlocked && !nowBlocked {
			rep.NewlyAllowed++
		}
		ruleIDs := make([]string, 0, len(dec.Findings))
		for _, f := range dec.Findings {
			ruleIDs = append(ruleIDs, f.RuleID)
		}
		rep.Deltas = append(rep.Deltas, ReplayDelta{
			Seq:            r.Seq,
			Source:         r.Source,
			Command:        cmd,
			PreviousAction: r.PreviousAction,
			NewAction:      dec.Action,
			RuleIDs:        strings.Join(ruleIDs, ","),
		})
	}
	return rep
}
