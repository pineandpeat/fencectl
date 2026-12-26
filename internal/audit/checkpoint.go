package audit

import "fmt"

// Checkpoint identifies a verified prefix of a local history. It is held in
// memory for one check and is not external evidence of the ledger's origin.
type Checkpoint struct {
	count int
	last  string
}

// Checkpoint validates all records without retaining commands or findings.
func (l *Ledger) Checkpoint() (Checkpoint, error) {
	var check chainCheck
	if err := l.scan(check.add); err != nil {
		return Checkpoint{}, err
	}
	return Checkpoint{count: check.valid, last: check.prev}, check.err
}

// ProbeEntriesSince checks that the same history was extended, and returns
// only new probe metadata. Ordinary events never accumulate during a live
// check. A partial result must be discarded on any verification error.
func (l *Ledger) ProbeEntriesSince(base Checkpoint) ([]Entry, error) {
	var check chainCheck
	var probes []Entry
	matched := base.count == 0
	err := l.scan(func(e Entry) {
		check.add(e)
		if check.err != nil {
			return
		}
		if check.valid == base.count {
			matched = check.prev == base.last
		}
		if !matched || check.valid <= base.count || e.Probe == "" {
			return
		}
		e.Command = ""
		e.Findings = capAndSortFindings(e.Findings)
		probes = append(probes, e)
	})
	if err != nil {
		return nil, err
	}
	if check.err != nil {
		return nil, check.err
	}
	if !matched {
		return nil, fmt.Errorf("audit history no longer contains the verified prefix")
	}
	return probes, nil
}
