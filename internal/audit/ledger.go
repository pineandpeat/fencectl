package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/pineandpeat/fencectl/internal/policy"
)

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is a single tamper-evident record in the JSONL audit ledger.
type Entry struct {
	Seq        int64            `json:"seq"`
	Timestamp  string           `json:"timestamp"`
	Source     string           `json:"source"`
	Command    string           `json:"command"`
	Action     policy.Action    `json:"action"`
	Findings   []policy.Finding `json:"findings,omitempty"`
	DurationMs int64            `json:"duration_ms,omitempty"`
	ExitCode   *int             `json:"exit_code,omitempty"`
	PrevHash   string           `json:"prev_hash"`
	Hash       string           `json:"hash"`
}

// Summary aggregates statistics over the audit ledger.
type Summary struct {
	Total      int            `json:"total"`
	Allowed    int            `json:"allowed"`
	Confirmed  int            `json:"confirmed"`
	Denied     int            `json:"denied"`
	ByRule     map[string]int `json:"by_rule"`
	BySource   map[string]int `json:"by_source"`
	ChainValid bool           `json:"chain_valid"`
}

var pathLocks sync.Map

func getPathMutex(path string) *sync.Mutex {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	m, _ := pathLocks.LoadOrStore(abs, &sync.Mutex{})
	return m.(*sync.Mutex)
}

// Ledger manages an append-only, SHA-256 hash-chained JSONL audit log.
type Ledger struct {
	path string
}

// DefaultPath returns ~/.fencectl/audit.jsonl.
func DefaultPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".fencectl-audit.jsonl"
	}
	return filepath.Join(home, ".fencectl", "audit.jsonl")
}

// Open returns a Ledger bound to path (or DefaultPath if empty).
func Open(path string) *Ledger {
	if path == "" {
		path = DefaultPath()
	}
	return &Ledger{path: path}
}

// Append writes a new hash-chained entry to disk safely across concurrent goroutines and processes.
func (l *Ledger) Append(source string, dec policy.Decision, durationMs int64, exitCode *int) (Entry, error) {
	pm := getPathMutex(l.path)
	pm.Lock()
	defer pm.Unlock()

	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return Entry{}, fmt.Errorf("create audit dir: %w", err)
	}

	unlock, err := lockFile(l.path)
	if err != nil {
		return Entry{}, fmt.Errorf("lock audit ledger: %w", err)
	}
	defer unlock()

	seq, prevHash, err := l.tailState()
	if err != nil {
		return Entry{}, err
	}

	entry := Entry{
		Seq:        seq + 1,
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		Source:     source,
		Command:    dec.Command,
		Action:     dec.Action,
		Findings:   dec.Findings,
		DurationMs: durationMs,
		ExitCode:   exitCode,
		PrevHash:   prevHash,
	}
	entry.Hash = computeHash(entry)

	line, err := json.Marshal(entry)
	if err != nil {
		return Entry{}, fmt.Errorf("marshal audit entry: %w", err)
	}

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return Entry{}, fmt.Errorf("open audit ledger: %w", err)
	}
	defer f.Close()

	if _, err := f.Write(append(line, '\n')); err != nil {
		return Entry{}, fmt.Errorf("write audit entry: %w", err)
	}
	return entry, nil
}

// ReadAll loads all entries from the ledger.
func (l *Ledger) ReadAll() ([]Entry, error) {
	f, err := os.Open(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("open audit ledger: %w", err)
	}
	defer f.Close()

	var entries []Entry
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		text := scanner.Text()
		if text == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(text), &e); err != nil {
			return nil, fmt.Errorf("corrupt audit entry at line %d: %w", lineNo, err)
		}
		entries = append(entries, e)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan audit ledger: %w", err)
	}
	return entries, nil
}

// Verify checks the cryptographic integrity of every record in the ledger.
func (l *Ledger) Verify() (int, error) {
	entries, err := l.ReadAll()
	if err != nil {
		return 0, err
	}
	expectedPrev := genesisHash
	for i, e := range entries {
		if e.Seq != int64(i+1) {
			return i, fmt.Errorf("sequence gap at record %d: expected seq %d, got %d", i+1, i+1, e.Seq)
		}
		if e.PrevHash != expectedPrev {
			return i, fmt.Errorf("broken hash chain at seq %d: expected prev_hash %s, got %s", e.Seq, expectedPrev, e.PrevHash)
		}
		if e.Hash != computeHash(e) {
			return i, fmt.Errorf("tampered record at seq %d: hash mismatch", e.Seq)
		}
		expectedPrev = e.Hash
	}
	return len(entries), nil
}

// Summarize computes aggregate counts and verifies the chain.
func (l *Ledger) Summarize() (Summary, []Entry, error) {
	entries, err := l.ReadAll()
	if err != nil {
		return Summary{}, nil, err
	}
	sum := Summary{
		Total:      len(entries),
		ByRule:     make(map[string]int),
		BySource:   make(map[string]int),
		ChainValid: true,
	}
	if _, verifyErr := l.Verify(); verifyErr != nil {
		sum.ChainValid = false
	}
	for _, e := range entries {
		sum.BySource[e.Source]++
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
	}
	return sum, entries, nil
}

func (l *Ledger) tailState() (int64, string, error) {
	entries, err := l.ReadAll()
	if err != nil {
		return 0, "", err
	}
	if len(entries) == 0 {
		return 0, genesisHash, nil
	}
	last := entries[len(entries)-1]
	return last.Seq, last.Hash, nil
}

func computeHash(e Entry) string {
	canonical := Entry{
		Seq:        e.Seq,
		Timestamp:  e.Timestamp,
		Source:     e.Source,
		Command:    e.Command,
		Action:     e.Action,
		Findings:   e.Findings,
		DurationMs: e.DurationMs,
		ExitCode:   e.ExitCode,
		PrevHash:   e.PrevHash,
	}
	raw, _ := json.Marshal(canonical)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
