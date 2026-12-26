package policy

import "github.com/pineandpeat/fencectl/internal/redact"

// Disposition is the instruction sent to an executor. It is not evidence that
// the host ran a tool or that a child process succeeded.
type Disposition string

const (
	Proceed         Disposition = "proceed"
	RequestApproval Disposition = "ask"
	Block           Disposition = "block"
	Observe         Disposition = "observe"
)

func Resolve(action Action, canAsk, shadow bool) Disposition {
	if shadow {
		return Observe
	}
	switch action {
	case ActionAllow:
		return Proceed
	case ActionConfirm:
		if canAsk {
			return RequestApproval
		}
	}
	return Block
}

// ForOutput returns a copy, keeping the original decision available to policy code.
func (d Decision) ForOutput() Decision {
	// A redactor cannot recognize every token format. Do not echo the input.
	d.Command = ""
	d.Findings = PublicFindings(d.Findings)
	// Runtime reasons can embed entire commands or arbitrary tool arguments.
	// Keep rule titles and remediation. File-based scan reports use PublicFindings directly.
	for i := range d.Findings {
		d.Findings[i].Reason = ""
		d.Findings[i].File = ""
	}
	return d
}

func PublicFindings(in []Finding) []Finding {
	if len(in) == 0 {
		return nil
	}
	out := make([]Finding, len(in))
	for i, f := range in {
		f.RuleID = redact.Text(f.RuleID).Text
		f.Title = redact.Text(f.Title).Text
		f.Reason = redact.Text(f.Reason).Text
		f.Remediation = redact.Text(f.Remediation).Text
		f.File = redact.Text(f.File).Text
		// A finding may originate in a project file. Its command is unnecessary
		// for a diagnostic and may include unrecognised credentials.
		f.Command = ""
		out[i] = f
	}
	return out
}
