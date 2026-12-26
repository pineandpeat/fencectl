package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pineandpeat/fencectl/internal/fsutil"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/redact"
)

const (
	genesisHash        = "0000000000000000000000000000000000000000000000000000000000000000"
	maxAuditCmdBytes   = 8192
	maxLabelBytes      = 128
	maxAuditFindings   = 64
	tailReadWindowSize = 256 * 1024
)

// Entry is a single tamper-evident record in the JSONL audit ledger.
type Entry struct {
	Seq         int64              `json:"seq"`
	Timestamp   string             `json:"timestamp"`
	Source      string             `json:"source"`
	Command     string             `json:"command"`
	Action      policy.Action      `json:"action"`
	Findings    []policy.Finding   `json:"findings,omitempty"`
	DurationMs  int64              `json:"duration_ms,omitempty"`
	ExitCode    *int               `json:"exit_code,omitempty"`
	Disposition policy.Disposition `json:"disposition,omitempty"`
	Probe       string             `json:"probe,omitempty"`
	PrevHash    string             `json:"prev_hash"`
	Hash        string             `json:"hash"`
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
	path           string
	retainCommands bool
	probe          string
}

// WithProbe adds an optional, per-challenge correlation tag to a copy.
// Never retain the marker command, even when normal replay is enabled.
func (l *Ledger) WithProbe(tag string) *Ledger {
	if tag == "" {
		return l
	}
	return &Ledger{path: l.path, probe: tag}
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

// OpenForReplay explicitly opts into retaining redacted commands. Findings
// always omit parameters, paths and input-derived descriptions.
func OpenForReplay(path string) *Ledger {
	l := Open(path)
	l.retainCommands = true
	return l
}

// Record reports missing evidence without writing user data into error logs.
func (l *Ledger) Record(w io.Writer, source string, dec policy.Decision, duration int64, exit *int, effect policy.Disposition) {
	if _, err := l.appendEntry(source, dec, duration, exit, effect); err != nil {
		fmt.Fprintln(w, "fencectl warning: audit incomplete (could not persist decision)")
	}
}

func sourceLabel(source string) string {
	source = capString(redact.Text(source).Text, maxLabelBytes)
	if strings.HasPrefix(source, "mcp:") {
		fields := strings.SplitN(source, ":", 3)
		return strings.Join(fields[:2], ":")
	}
	if strings.HasPrefix(source, "hook:") {
		parts := strings.Split(source, ":")
		start := 2
		if len(parts) > 1 && parts[1] == "shadow" {
			start++
		}
		if len(parts) > start {
			switch strings.ToLower(parts[start]) {
			case "bash", "shell", "read", "write", "edit", "multiedit", "webfetch", "apply_patch", "exec_command", "run_shell_command", "run_command", "write_file", "edit_file", "read_file", "replace", "web_fetch", "read_url_content", "invalid":
			default:
				parts[start] = "other"
			}
			return strings.Join(parts[:start+1], ":")
		}
	}
	return source
}

// Append writes a new hash-chained entry to disk safely across concurrent goroutines and processes.
func (l *Ledger) Append(source string, dec policy.Decision, durationMs int64, exitCode *int) (Entry, error) {
	return l.appendEntry(source, dec, durationMs, exitCode, "")
}

func (l *Ledger) appendEntry(source string, dec policy.Decision, durationMs int64, exitCode *int, effect policy.Disposition) (Entry, error) {
	pm := getPathMutex(l.path)
	pm.Lock()
	defer pm.Unlock()

	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return Entry{}, fmt.Errorf("create audit dir: %w", err)
	}

	unlock, err := fsutil.LockFile(l.path)
	if err != nil {
		return Entry{}, fmt.Errorf("lock audit ledger: %w", err)
	}
	defer unlock()

	seq, prevHash, separate, err := l.tailState()
	if err != nil {
		return Entry{}, err
	}

	var boundedCmd string
	if l.retainCommands {
		boundedCmd = capString(redact.Text(dec.Command).Text, maxAuditCmdBytes)
	}
	boundedFindings := capAndSortFindings(dec.Findings)
	source = sourceLabel(source)

	entry := Entry{
		Probe:       l.probe,
		Seq:         seq + 1,
		Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
		Source:      source,
		Disposition: effect,
		Command:     boundedCmd,
		Action:      dec.Action,
		Findings:    boundedFindings,
		DurationMs:  durationMs,
		ExitCode:    exitCode,
		PrevHash:    prevHash,
	}
	h, err := computeHash(entry)
	if err != nil {
		return Entry{}, fmt.Errorf("hash audit entry: %w", err)
	}
	entry.Hash = h

	line, err := json.Marshal(entry)
	if err != nil {
		return Entry{}, fmt.Errorf("marshal audit entry: %w", err)
	}

	if separate {
		line = append([]byte{'\n'}, line...)
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return Entry{}, fmt.Errorf("open audit ledger: %w", err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return Entry{}, fmt.Errorf("write audit entry: %w", err)
	}
	if err := f.Close(); err != nil {
		return Entry{}, fmt.Errorf("close audit entry: %w", err)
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
	return verifyEntries(entries)
}

func verifyEntries(entries []Entry) (int, error) {
	expectedPrev := genesisHash
	for i, e := range entries {
		if e.Seq != int64(i+1) {
			return i, fmt.Errorf("sequence gap at record %d: expected seq %d, got %d", i+1, i+1, e.Seq)
		}
		if e.PrevHash != expectedPrev {
			return i, fmt.Errorf("broken hash chain at seq %d: expected prev_hash %s, got %s", e.Seq, expectedPrev, e.PrevHash)
		}
		expectedHash, err := computeHash(e)
		if err != nil || e.Hash != expectedHash {
			return i, fmt.Errorf("tampered record at seq %d: hash mismatch", e.Seq)
		}
		expectedPrev = e.Hash
	}
	return len(entries), nil
}

// VerifiedEntries reads a single snapshot for internal processing. It may
// contain opt-in commands. Export only a sanitized summary or replay delta.
func (l *Ledger) VerifiedEntries() ([]Entry, error) {
	entries, err := l.ReadAll()
	if err != nil {
		return nil, err
	}
	if _, err = verifyEntries(entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// Summarize verifies original records, then projects the public view.
// Legacy logs and opt-in command capture must not leak into audit or watch.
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
	if _, verifyErr := verifyEntries(entries); verifyErr != nil {
		sum.ChainValid = false
	}
	for i := range entries {
		e := &entries[i]
		e.Command = ""
		e.Findings = capAndSortFindings(e.Findings)
		e.Source = sourceLabel(e.Source)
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

// tailState reads only the final line from disk in O(1) time instead of parsing the entire ledger.
// Read only the final record during appends. Preserve a partially written
// record for inspection. A complete record that only lacks its trailing LF
// can be separated safely from the next record in the same append.
func (l *Ledger) tailState() (int64, string, bool, error) {
	f, err := os.Open(l.path)
	if os.IsNotExist(err) {
		return 0, genesisHash, false, nil
	}
	if err != nil {
		return 0, "", false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, "", false, err
	}
	size := info.Size()
	if size == 0 {
		return 0, genesisHash, false, nil
	}
	window := min(int64(tailReadWindowSize), size)
	buf := make([]byte, window)
	if _, err := f.ReadAt(buf, size-window); err != nil {
		return 0, "", false, err
	}
	separator := buf[len(buf)-1] != '\n'
	trimmed := bytes.TrimRight(buf, "\r\n")
	i := bytes.LastIndexByte(trimmed, '\n')
	var last Entry
	if i < 0 && size > window {
		// The tail includes only part of an unusually long line.
		entries, err := l.ReadAll()
		if err != nil {
			return 0, "", false, err
		}
		if len(entries) == 0 {
			return 0, genesisHash, separator, nil
		}
		last = entries[len(entries)-1]
	} else if len(trimmed) == 0 {
		return 0, genesisHash, separator, nil
	} else if err := json.Unmarshal(trimmed[i+1:], &last); err != nil {
		return 0, "", false, fmt.Errorf("incomplete audit record")
	}
	hash, err := computeHash(last)
	if err != nil || hash != last.Hash || last.Seq < 1 {
		return 0, "", false, fmt.Errorf("invalid final audit record")
	}
	return last.Seq, last.Hash, separator, nil
}

func computeHash(e Entry) (string, error) {
	canonical := Entry{
		Probe:       e.Probe,
		Seq:         e.Seq,
		Timestamp:   e.Timestamp,
		Source:      e.Source,
		Disposition: e.Disposition,
		Command:     e.Command,
		Action:      e.Action,
		Findings:    e.Findings,
		DurationMs:  e.DurationMs,
		ExitCode:    e.ExitCode,
		PrevHash:    e.PrevHash,
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func capString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "...(truncated)"
}

func capAndSortFindings(in []policy.Finding) []policy.Finding {
	if len(in) == 0 {
		return nil
	}
	n := len(in)
	if n > maxAuditFindings {
		n = maxAuditFindings
	}
	out := make([]policy.Finding, n)
	for i := 0; i < n; i++ {
		f := in[i]
		out[i] = policy.Finding{RuleID: capString(redact.Text(f.RuleID).Text, maxLabelBytes), Action: f.Action, Severity: f.Severity}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out
}
