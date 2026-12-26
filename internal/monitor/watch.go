package monitor

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/redact"
	"github.com/pineandpeat/fencectl/internal/state"
)

const (
	ansiClear  = "\x1b[2J\x1b[H"
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
)

// Options configures the real-time terminal security monitor.
type Options struct {
	Interval   time.Duration
	Limit      int
	Once       bool
	Color      bool
	StateStore *state.Store
}

// RenderFrame renders a single live snapshot of the audit ledger into a terminal dashboard string.
func RenderFrame(ledger *audit.Ledger, limit int, color bool) (string, error) {
	return RenderFrameWithState(ledger, nil, limit, color)
}

// RenderFrameWithState renders a live snapshot including active session lockdown and secret taint alerts.
func RenderFrameWithState(ledger *audit.Ledger, store *state.Store, limit int, color bool) (string, error) {
	if limit <= 0 {
		limit = 12
	}
	sum, entries, err := ledger.SummarizeRecent(limit)
	if err != nil {
		return "", err
	}

	c := func(code, s string) string {
		if !color {
			return s
		}
		return code + s + ansiReset
	}

	var b strings.Builder
	now := time.Now().Format("15:04:05")
	b.WriteString(c(ansiBold+ansiCyan, "fencectl Live Multi-Agent Security Monitor"))
	b.WriteString(c(ansiDim, fmt.Sprintf("  [%s]\n", now)))
	b.WriteString(strings.Repeat("─", 74) + "\n")

	chainText := c(ansiGreen, "VALID (SHA-256 chain intact)")
	if sum.Total == 0 {
		chainText = c(ansiDim, "EMPTY (no records to verify)")
	} else if !sum.ChainValid {
		chainText = c(ansiRed, "TAMPERED (INTEGRITY ALERT!)")
	}

	b.WriteString(fmt.Sprintf("  Chain     : %s\n", chainText))
	b.WriteString(fmt.Sprintf("  Decisions : total=%d  %s=%d  %s=%d  %s=%d\n",
		sum.Total,
		c(ansiGreen, "allow"), sum.Allowed,
		c(ansiYellow, "confirm"), sum.Confirmed,
		c(ansiRed, "deny"), sum.Denied,
	))
	fmt.Fprintf(&b, "  Instructions : %s\n", sum.ByDisposition)

	if store != nil {
		alerts, aErr := store.ActiveAlerts(time.Now())
		if aErr != nil {
			b.WriteString(c(ansiYellow, "  Warning: session state unavailable. Active alerts unknown.\n"))
		} else if len(alerts) > 0 {
			b.WriteString("\n" + c(ansiBold+ansiRed, "  ACTIVE STATEFUL DEFENSE ALERTS:") + "\n")
			for _, a := range alerts {
				session := redact.Text(a.SessionID).Text
				if a.Locked {
					fmt.Fprintf(&b, "    %s session=%q (%q) — review the session before unlocking\n",
						c(ansiBold+ansiRed, "[LOCKDOWN]"), session, redact.Text(a.LockReason).Text)
				}
				if a.TaintedUntil != nil && time.Now().Before(*a.TaintedUntil) {
					b.WriteString(fmt.Sprintf("    %s session=%q source=%s until=%s\n",
						c(ansiBold+ansiYellow, "[TAINTED ]"), session, a.TaintedBy, a.TaintedUntil.UTC().Format("15:04:05Z")))
				}
			}
		}
	}

	// Per-source / per-agent summary
	if len(sum.BySource) > 0 {
		b.WriteString("\n" + c(ansiBold, "  Active Sources / Agents:") + "\n")
		sources := sortedKeys(sum.BySource)
		for _, src := range sources[:minInt(len(sources), 6)] {
			cnt := sum.BySource[src]
			bar := makeBar(cnt, sum.Total, 18)
			b.WriteString(fmt.Sprintf("    %-28s %s %d\n", truncate(src, 28), c(ansiCyan, bar), cnt))
		}
	}

	// Top triggered rules
	if len(sum.ByRule) > 0 {
		b.WriteString("\n" + c(ansiBold, "  Top Triggered Security Rules:") + "\n")
		rules := sortedKeys(sum.ByRule)
		maxRule := sum.ByRule[rules[0]]
		for _, r := range rules[:minInt(len(rules), 5)] {
			cnt := sum.ByRule[r]
			bar := makeBar(cnt, maxRule, 18)
			b.WriteString(fmt.Sprintf("    %-34s %s %d\n", truncate(r, 34), c(ansiRed, bar), cnt))
		}
	}

	// Live event stream
	b.WriteString("\n" + c(ansiBold, fmt.Sprintf("  Recent Decisions (last %d):", len(entries))) + "\n")
	if len(entries) == 0 {
		b.WriteString(c(ansiDim, "    (no events recorded yet — run `fencectl check --audit ...` or hook an agent)\n"))
	} else {
		for i := len(entries) - 1; i >= 0; i-- {
			e := entries[i]
			ts := e.Timestamp
			if len(ts) >= 19 {
				ts = ts[11:19]
			}
			badge := formatActionBadge(e.Action, color)
			b.WriteString(fmt.Sprintf("    #%-4d %s  %s  %-18s  %s\n",
				e.Seq,
				c(ansiDim, ts),
				badge,
				truncate(e.Source, 18),
				string(e.Disposition),
			))
		}
	}

	return b.String(), nil
}

// Watch streams live frames to w until ctx is cancelled (or once if opts.Once is true).
func Watch(ctx context.Context, ledger *audit.Ledger, w io.Writer, opts Options) error {
	if opts.Interval <= 0 {
		opts.Interval = 500 * time.Millisecond
	}
	if opts.Limit <= 0 {
		opts.Limit = 12
	}

	render := func(clearScreen bool) error {
		frame, err := RenderFrameWithState(ledger, opts.StateStore, opts.Limit, opts.Color)
		if err != nil {
			return err
		}
		if clearScreen {
			if _, err = io.WriteString(w, ansiClear); err != nil {
				return err
			}
		}
		_, err = io.WriteString(w, frame)
		return err
	}

	if err := render(!opts.Once); err != nil {
		return err
	}
	if opts.Once {
		return nil
	}

	ticker := time.NewTicker(opts.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := render(true); err != nil {
				return err
			}
		}
	}
}

func formatActionBadge(act policy.Action, color bool) string {
	label := fmt.Sprintf("%-7s", strings.ToUpper(string(act)))
	if !color {
		return label
	}
	switch act {
	case policy.ActionDeny:
		return ansiBold + ansiRed + label + ansiReset
	case policy.ActionConfirm:
		return ansiBold + ansiYellow + label + ansiReset
	default:
		return ansiBold + ansiGreen + label + ansiReset
	}
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	return keys
}

func makeBar(val, maxVal, width int) string {
	if maxVal <= 0 || val <= 0 {
		return strings.Repeat("░", width)
	}
	filled := (val * width) / maxVal
	if filled == 0 {
		filled = 1
	}
	if filled > width {
		filled = width
	}
	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return redact.Prefix(s, max)
	}
	return redact.Prefix(s, max-3) + "..."
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
