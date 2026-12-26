package audit

import (
	"fmt"
	"slices"

	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/redact"
)

// Instructions counts recorded dispositions. An instruction does not prove
// execution or a filesystem effect. Older entries can lack a disposition.
type Instructions struct {
	Proceed int `json:"proceed"`
	Ask     int `json:"ask"`
	Block   int `json:"block"`
	Observe int `json:"observe"`
	Unknown int `json:"unknown"`
}

func (d *Instructions) count(disposition policy.Disposition) {
	switch disposition {
	case policy.Proceed:
		d.Proceed++
	case policy.RequestApproval:
		d.Ask++
	case policy.Block:
		d.Block++
	case policy.Observe:
		d.Observe++
	default:
		d.Unknown++
	}
}

func (d Instructions) String() string {
	return fmt.Sprintf("proceed=%d  ask=%d  block=%d  observe=%d  unknown=%d",
		d.Proceed, d.Ask, d.Block, d.Observe, d.Unknown)
}

// Summarize returns the full sanitized history.
func (l *Ledger) Summarize() (Summary, []Entry, error) {
	return l.SummarizeRecent(0)
}

// SummarizeRecent checks the whole history, retaining only the requested
// tail in chronological order. A nonpositive limit keeps all records.
func (l *Ledger) SummarizeRecent(limit int) (Summary, []Entry, error) {
	sum := Summary{
		ByRule:   make(map[string]int),
		BySource: make(map[string]int),
	}
	var check chainCheck
	var recent []Entry
	next := 0
	err := l.scan(func(e Entry) {
		check.add(e)
		e.Command = ""
		e.Timestamp = redact.Printable(e.Timestamp)
		e.Action = policy.Action(redact.Printable(string(e.Action)))
		e.Disposition = policy.Disposition(redact.Printable(string(e.Disposition)))
		e.Findings = capAndSortFindings(e.Findings)
		e.Source = sourceLabel(e.Source)
		sum.Total++
		sum.BySource[e.Source]++
		sum.ByDisposition.count(e.Disposition)
		switch e.Action {
		case policy.ActionAllow:
			sum.Allowed++
		case policy.ActionConfirm:
			sum.Confirmed++
		case policy.ActionDeny:
			sum.Denied++
		}
		for _, f := range e.Findings {
			sum.ByRule[f.RuleID]++
		}
		// Grow on demand. A caller can request more than the history size.
		if limit <= 0 || len(recent) < limit {
			recent = append(recent, e)
		} else {
			recent[next] = e
			next = (next + 1) % limit
		}
	})
	if err != nil {
		return Summary{}, nil, err
	}
	sum.ChainValid = check.err == nil
	if next != 0 {
		recent = slices.Concat(recent[next:], recent[:next])
	}
	return sum, recent, nil
}
