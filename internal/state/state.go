package state

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pineandpeat/fencectl/internal/fsutil"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/strictjson"
)

const (
	DefaultDenyThreshold   = 3
	DefaultDenyWindow      = 60 * time.Second
	DefaultTaintTTL        = 5 * time.Minute
	DefaultWriteBurstLimit = 25
	DefaultWriteWindow     = 60 * time.Second
)

// SessionState tracks stateful security posture for one coding agent session.
type SessionState struct {
	SessionID    string      `json:"session_id"`
	Locked       bool        `json:"locked"`
	LockedAt     *time.Time  `json:"locked_at,omitempty"`
	LockReason   string      `json:"lock_reason,omitempty"`
	RecentDenies []time.Time `json:"recent_denies,omitempty"`
	TaintedUntil *time.Time  `json:"tainted_until,omitempty"`
	TaintedBy    string      `json:"tainted_by,omitempty"`
	RecentWrites []time.Time `json:"recent_writes,omitempty"`
}

const maxStateBytes = 32 << 20

// StoreData is the JSON schema persisted in ~/.fencectl/state.json.
type StoreData struct {
	Version  int                      `json:"version"`
	Sessions map[string]*SessionState `json:"sessions"`
}

// Store manages cross-step taint tracking, escalation circuit-breakers, and blast-radius limits.
type Store struct {
	path            string
	DenyThreshold   int
	DenyWindow      time.Duration
	TaintTTL        time.Duration
	WriteBurstLimit int
	WriteWindow     time.Duration
}

var storeLocks sync.Map

func getStoreMutex(path string) *sync.Mutex {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	m, _ := storeLocks.LoadOrStore(abs, &sync.Mutex{})
	return m.(*sync.Mutex)
}

// DefaultPath returns ~/.fencectl/state.json.
func DefaultPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".fencectl-state.json"
	}
	return filepath.Join(home, ".fencectl", "state.json")
}

// Open returns a stateful defense Store bound to path (or DefaultPath if empty).
func Open(path string) *Store {
	if strings.TrimSpace(path) == "" {
		path = DefaultPath()
	}
	return &Store{
		path:            path,
		DenyThreshold:   DefaultDenyThreshold,
		DenyWindow:      DefaultDenyWindow,
		TaintTTL:        DefaultTaintTTL,
		WriteBurstLimit: DefaultWriteBurstLimit,
		WriteWindow:     DefaultWriteWindow,
	}
}

func (s *Store) withLock(fn func() error) error {
	mu := getStoreMutex(s.path)
	mu.Lock()
	defer mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	unlock, err := fsutil.LockFile(s.path)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

// EvaluateAndRecord atomically performs PreCheck + RecordOutcome under a single cross-process lock,
// eliminating split-transaction accounting races and double disk reads.
// Fails closed if state.json is corrupted rather than silently wiping lockdowns.
func (s *Store) EvaluateAndRecord(sessionID string, dec policy.Decision, isMutating, isEgress, touchedSecret bool, secretSource string, now time.Time) policy.Decision {
	if strings.TrimSpace(sessionID) == "" {
		return dec
	}
	err := s.withLock(func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			dec.Findings = append(dec.Findings, corruptStoreFinding(s.path, err))
			dec.Action = policy.ActionDeny
			return nil
		}
		if sess := data.Sessions[sessionID]; sess != nil {
			stateFindings := s.checkSession(sess, sessionID, isMutating, isEgress, now)
			if len(stateFindings) > 0 {
				dec.Findings = append(dec.Findings, stateFindings...)
				for _, f := range stateFindings {
					dec.Action = policy.MaxAction(dec.Action, f.Action)
				}
			}
		}
		s.applyOutcome(data, sessionID, dec, isMutating, touchedSecret, secretSource, now)
		return s.saveUnlocked(data)
	})
	if err != nil {
		dec.Findings = append(dec.Findings, corruptStoreFinding(s.path, err))
		dec.Action = policy.ActionDeny
	}
	return dec
}

// PreCheck evaluates whether an incoming tool/command call should be blocked or escalated
// due to an active Session Lockdown, Cross-Step Secret Taint, or Blast-Radius burst.
func (s *Store) PreCheck(sessionID string, isMutating, isEgress bool, now time.Time) []policy.Finding {
	if strings.TrimSpace(sessionID) == "" {
		return nil
	}
	var out []policy.Finding
	err := s.withLock(func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			out = append(out, corruptStoreFinding(s.path, err))
			return nil
		}
		sess, ok := data.Sessions[sessionID]
		if !ok {
			return nil
		}
		out = s.checkSession(sess, sessionID, isMutating, isEgress, now)
		return nil
	})
	if err != nil {
		out = append(out, corruptStoreFinding(s.path, err))
	}
	return out
}

func (s *Store) checkSession(sess *SessionState, sessionID string, isMutating, isEgress bool, now time.Time) []policy.Finding {
	var out []policy.Finding

	if sess.Locked && (isMutating || isEgress) {
		out = append(out, policy.Finding{
			RuleID:      "state/session-lockdown",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "Session locked down by escalation circuit-breaker",
			Reason:      fmt.Sprintf("session %q is in lockdown (%s); mutating and network actions are denied until unlocked", sessionID, sess.LockReason),
			Remediation: "Inspect recent denials with `fencectl audit`, then unlock only the intended session.",
		})
	}

	if isEgress && sess.TaintedUntil != nil && now.Before(*sess.TaintedUntil) {
		out = append(out, policy.Finding{
			RuleID:      "state/tainted-egress-blocked",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "Cross-step secret taint blocks outbound network or MCP egress",
			Reason:      fmt.Sprintf("session %q recently accessed sensitive data (%s); outbound egress is blocked until %s", sessionID, sess.TaintedBy, sess.TaintedUntil.UTC().Format(time.RFC3339)),
			Remediation: "Complete secret handling offline or clear session taint explicitly via `fencectl unlock --session <id>` after verifying no secrets are transmitted.",
		})
	}

	if isMutating {
		recent := pruneWindow(sess.RecentWrites, now, s.WriteWindow)
		if len(recent) >= s.WriteBurstLimit {
			out = append(out, policy.Finding{
				RuleID:      "state/blast-radius-burst",
				Action:      policy.ActionConfirm,
				Severity:    policy.SeverityHigh,
				Title:       "High-velocity file mutation burst detected (blast-radius guard)",
				Reason:      fmt.Sprintf("session %q performed %d write/delete operations within %s (limit %d)", sessionID, len(recent), s.WriteWindow, s.WriteBurstLimit),
				Remediation: "Pause and verify the agent is not stuck in a destructive edit/delete loop.",
			})
		}
	}

	return out
}

// RecordOutcome updates session circuit-breaker, secret taint, and write-burst state.
func (s *Store) RecordOutcome(sessionID string, dec policy.Decision, isMutating, touchedSecret bool, secretSource string, now time.Time) (*SessionState, error) {
	if strings.TrimSpace(sessionID) == "" {
		return nil, nil
	}
	var out *SessionState
	err := s.withLock(func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		sess := s.applyOutcome(data, sessionID, dec, isMutating, touchedSecret, secretSource, now)
		if err := s.saveUnlocked(data); err != nil {
			return err
		}
		cp := *sess
		out = &cp
		return nil
	})
	return out, err
}

func (s *Store) applyOutcome(data *StoreData, sessionID string, dec policy.Decision, isMutating, touchedSecret bool, secretSource string, now time.Time) *SessionState {
	sess, ok := data.Sessions[sessionID]
	if !ok {
		sess = &SessionState{SessionID: sessionID}
		data.Sessions[sessionID] = sess
	}

	if dec.Action == policy.ActionDeny && !hasRule(dec.Findings, "state/session-lockdown") {
		sess.RecentDenies = append(pruneWindow(sess.RecentDenies, now, s.DenyWindow), now)
		if len(sess.RecentDenies) >= s.DenyThreshold && !sess.Locked {
			t := now.UTC()
			sess.Locked = true
			sess.LockedAt = &t
			sess.LockReason = fmt.Sprintf("%d DENY events within %s", len(sess.RecentDenies), s.DenyWindow)
		}
	}

	if touchedSecret {
		until := now.UTC().Add(s.TaintTTL)
		sess.TaintedUntil = &until
		sess.TaintedBy = "sensitive-secret-access"
		if secretSource == "sensitive-path" {
			sess.TaintedBy = secretSource
		}
	}

	if isMutating && dec.Action == policy.ActionAllow {
		sess.RecentWrites = append(pruneWindow(sess.RecentWrites, now, s.WriteWindow), now)
	}
	return sess
}

// Unlock clears lockdown and taint flags for a specific session (or all sessions if sessionID == "").
func (s *Store) Unlock(sessionID string) (int, error) {
	cleared := 0
	err := s.withLock(func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		for id, sess := range data.Sessions {
			if sessionID != "" && id != sessionID {
				continue
			}
			if sess.Locked || sess.TaintedUntil != nil || len(sess.RecentDenies) > 0 || len(sess.RecentWrites) > 0 {
				sess.Locked = false
				sess.LockedAt = nil
				sess.LockReason = ""
				sess.RecentDenies = nil
				sess.TaintedUntil = nil
				sess.TaintedBy = ""
				sess.RecentWrites = nil
				cleared++
			}
		}
		return s.saveUnlocked(data)
	})
	return cleared, err
}

// ActiveAlerts returns sessions currently in lockdown or active taint (used by `fencectl watch` & `status`).
func (s *Store) ActiveAlerts(now time.Time) ([]SessionState, error) {
	var out []SessionState
	err := s.withLock(func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		for _, sess := range data.Sessions {
			tainted := sess.TaintedUntil != nil && now.Before(*sess.TaintedUntil)
			if sess.Locked || tainted {
				out = append(out, *sess)
			}
		}
		return nil
	})
	return out, err
}

func (s *Store) loadUnlocked() (*StoreData, error) {
	raw, err := fsutil.ReadRegular(s.path, maxStateBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return &StoreData{Version: 1, Sessions: make(map[string]*SessionState)}, nil
		}
		return nil, fmt.Errorf("read state store %q: %w", s.path, err)
	}
	// A missing file is a fresh profile. An existing file must describe a
	// complete supported state, including unambiguous keys and session IDs.
	obj, err := strictjson.Decode(raw)
	var data StoreData
	sessions, ok := obj["sessions"].(map[string]any)
	if err != nil || len(obj) != 2 || obj["version"] == nil || !ok ||
		json.Unmarshal(raw, &data) != nil || data.Version != 1 || data.Sessions == nil {
		return nil, fmt.Errorf("invalid or unsupported session state at %q; refusing to overwrite", s.path)
	}
	for id, session := range data.Sessions {
		fields, ok := sessions[id].(map[string]any)
		if session == nil || !ok || fields["locked"] == nil || strings.TrimSpace(id) == "" || id != session.SessionID {
			return nil, fmt.Errorf("inconsistent session identity at %q; refusing to overwrite", s.path)
		}
		// encoding/json also accepts upper-case aliases for lower-case tags.
		for key := range fields {
			switch key {
			case "session_id", "locked", "locked_at", "lock_reason", "recent_denies", "tainted_until", "tainted_by", "recent_writes":
			default:
				return nil, fmt.Errorf("noncanonical session field at %q; refusing to overwrite", s.path)
			}
		}
		// Old records may contain full tool arguments. Only expose categories.
		if session.TaintedBy != "" && session.TaintedBy != "sensitive-path" {
			session.TaintedBy = "sensitive-secret-access"
		}
	}
	return &data, nil
}

func (s *Store) saveUnlocked(data *StoreData) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if len(b)+1 > maxStateBytes {
		return fmt.Errorf("session state exceeds 32 MiB, refusing to overwrite")
	}
	return fsutil.AtomicWriteFile(s.path, append(b, '\n'), 0o600)
}

func corruptStoreFinding(path string, err error) policy.Finding {
	return policy.Finding{
		RuleID:      "state/corrupt-store-lockdown",
		Action:      policy.ActionDeny,
		Severity:    policy.SeverityCritical,
		Title:       "Stateful defense store corrupted or unreadable (fail-closed)",
		Reason:      err.Error(),
		File:        path,
		Remediation: "Inspect " + path + " for tampering or disk corruption before removing or resetting it.",
	}
}

func pruneWindow(ts []time.Time, now time.Time, window time.Duration) []time.Time {
	cutoff := now.Add(-window)
	var out []time.Time
	for _, t := range ts {
		if !t.Before(cutoff) {
			out = append(out, t)
		}
	}
	return out
}

func hasRule(findings []policy.Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}
