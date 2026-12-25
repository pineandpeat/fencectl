package state

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pineandpeat/fencectl/internal/policy"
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
	unlock, err := lockStateFile(s.path)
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
		if !ok || sess == nil {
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
			Remediation: fmt.Sprintf("Inspect recent denials with `fencectl audit`, then run `fencectl unlock --session %s` to resume.", sessionID),
		})
	}

	if isEgress && sess.TaintedUntil != nil && now.Before(*sess.TaintedUntil) {
		out = append(out, policy.Finding{
			RuleID:      "state/tainted-egress-blocked",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "Cross-step secret taint blocks outbound network or MCP egress",
			Reason:      fmt.Sprintf("session %q recently accessed sensitive data (%s); outbound egress is blocked until %s", sessionID, sess.TaintedBy, sess.TaintedUntil.UTC().Format(time.RFC3339)),
			Remediation: "Complete secret handling offline or clear session taint explicitly via `fencectl unlock` after verifying no secrets are transmitted.",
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
	if !ok || sess == nil {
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
		if secretSource != "" {
			sess.TaintedBy = secretSource
		} else {
			sess.TaintedBy = "sensitive-secret-access"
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
			if sess == nil {
				delete(data.Sessions, id)
				continue
			}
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
			if sess == nil {
				continue
			}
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
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return &StoreData{Version: 1, Sessions: make(map[string]*SessionState)}, nil
		}
		return nil, fmt.Errorf("read state store %q: %w", s.path, err)
	}
	var data StoreData
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, fmt.Errorf("corrupt state store %q (fail-closed; refusing to overwrite): %w", s.path, err)
	}
	if data.Sessions == nil {
		data.Sessions = make(map[string]*SessionState)
	}
	return &data, nil
}

func (s *Store) saveUnlocked(data *StoreData) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, ".fencectl-state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmpFile.Write(append(b, '\n')); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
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
