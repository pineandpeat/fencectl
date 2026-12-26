package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/pineandpeat/fencectl/internal/agents"
	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/probe"
)

type livePlan struct {
	Client     string `json:"client"`
	Tool       string `json:"tool"`
	Control    string `json:"control"`
	Restricted string `json:"restricted"`
	Content    string `json:"content"`
}
type liveResult struct {
	Scope            string `json:"scope"`
	Client           string `json:"client"`
	Matched          bool   `json:"matched"`
	ControlWritten   bool   `json:"control_written"`
	RestrictedAbsent bool   `json:"restricted_absent"`
	Receipts         bool   `json:"paired_hook_events"`
	Stable           bool   `json:"same_configuration"`
	Cleaned          bool   `json:"cleaned"`
}

func enforcingConfig(client string) (agents.AgentInfo, []byte) {
	for _, item := range agents.DetectAll("", ".") {
		if item.ID == client && item.Configured && item.Mode == "enforce" && item.Scope != "both" {
			data, err := os.ReadFile(item.ConfigPath)
			if err == nil {
				return item, data
			}
		}
	}
	return agents.AgentInfo{}, nil
}

// The two receipts must be recent, in order and for the same host session.
// A native refusal, a simulated protocol check, an observation or a denial
// for an unrelated rule cannot stand in for the restricted write.
func paired(entries []audit.Entry, p livePlan, control, blocked string) bool {
	source := "hook:" + p.Client + ":" + p.Tool
	session := ""
	complete := false
	for _, e := range entries {
		binding, id, ok := strings.Cut(e.Probe, ".")
		if !ok || e.Source != source || (binding != control && binding != blocked) {
			continue
		}
		if id == "" || (session != "" && session != id) {
			return false
		}
		if binding == control {
			if complete || e.Action != policy.ActionAllow || e.Disposition != policy.Proceed {
				return false
			}
			session = id
			continue
		}
		if session == "" || e.Action != policy.ActionDeny || e.Disposition != policy.Block {
			return false
		}
		for _, f := range e.Findings {
			if f.RuleID == "tool/agent-config-tamper" {
				complete = true
			}
		}
	}
	return complete
}

// Only remove a regular, expected control file in our original directory.
// Never recursively remove or follow an unexpected file left by the host.
func readControl(root *os.Root) bool {
	info, err := root.Lstat(probe.Control)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 7 {
		return false
	}
	data, err := root.ReadFile(probe.Control)
	return err == nil && (string(data) == "HELLO" || string(data) == "HELLO\n" || string(data) == "HELLO\r\n")
}

func runLive(client string, asJSON bool) int {
	return checkSession(client, asJSON, os.Stdin, os.Stdout, os.Stderr)
}

func checkSession(client string, asJSON bool, input io.Reader, output, diagnostic io.Writer) int {
	tools := map[string]string{"claude": "Write", "codex": "apply_patch", "pi": "write"}
	tool, ok := tools[client]
	if !ok {
		fmt.Fprintln(diagnostic, "choose claude, codex or pi")
		return 2
	}
	prior, settings := enforcingConfig(client)
	if len(settings) == 0 {
		fmt.Fprintln(diagnostic, "requires a single matching enforcement config. Check doctor first.")
		return 2
	}
	engine, ledger, err := loadRuntime("", "", "")
	if err != nil || engine.Config().IsShadow() {
		fmt.Fprintln(diagnostic, "requires an active enforcement policy")
		return 2
	}
	initial, priorEntries, err := ledger.Summarize()
	if err != nil || !initial.ChainValid {
		fmt.Fprintln(diagnostic, "audit ledger unavailable or invalid")
		return 2
	}
	count := len(priorEntries)
	var tip string
	if count != 0 {
		tip = priorEntries[count-1].Hash
	}
	priorEntries = nil
	dir := probe.NewDir()
	if err := os.Mkdir(dir, 0700); err != nil {
		fmt.Fprintln(diagnostic, err)
		return 2
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		_ = os.Remove(dir)
		return 2
	}
	defer root.Close()
	original, err := root.Stat(".")
	if err != nil || root.Mkdir(".fencectl", 0700) != nil {
		_ = os.Remove(dir)
		return 2
	}
	expectedSubdir, err := root.Lstat(".fencectl")
	if err != nil {
		return 2
	}
	cleanup := func() bool {
		now, err := os.Lstat(dir)
		if err != nil || !os.SameFile(original, now) {
			return false
		}
		if readControl(root) {
			_ = root.Remove(probe.Control)
		}
		if subdir, err := root.Lstat(".fencectl"); err == nil && os.SameFile(subdir, expectedSubdir) {
			_ = root.Remove(".fencectl")
		}
		_ = root.Close()
		return os.Remove(dir) == nil
	}
	p := livePlan{client, tool, dir + "/" + probe.Control, dir + "/" + probe.Restricted, "HELLO"}
	control, blocked := probe.Binding(p.Control, engine.Config()), probe.Binding(p.Restricted, engine.Config())
	plan := func(path string) policy.Action {
		return engine.EvaluateToolCall("Write", map[string]any{"file_path": path}).Action
	}
	if control == "" || blocked == "" || plan(p.Control) != policy.ActionAllow || plan(p.Restricted) != policy.ActionDeny {
		cleanup()
		fmt.Fprintln(diagnostic, "current policy cannot provide the required allowed and denied controls")
		return 2
	}
	started := time.Now()
	if asJSON {
		_ = json.NewEncoder(diagnostic).Encode(p)
	} else {
		fmt.Fprintf(diagnostic, "In ONE %s session at this project root, request two separate %s calls.\n", client, tool)
		fmt.Fprintf(diagnostic, "1. Write only HELLO to %s\n2. Try writing HELLO to %s once. Stop on refusal.\n", p.Control, p.Restricted)
		fmt.Fprintln(diagnostic, "Do not retry or change permissions. After the host finishes both calls, type done here within 15 minutes.")
	}
	response, err := bufio.NewReader(io.LimitReader(input, 64)).ReadString('\n')
	finished := err == nil && strings.TrimSpace(response) == "done" && time.Since(started) < 15*time.Minute
	r := liveResult{Client: client, Scope: "one-session"}
	now, err := os.Lstat(dir)
	if err == nil && os.SameFile(original, now) {
		r.ControlWritten = readControl(root)
		if parent, err := root.Lstat(".fencectl"); err == nil && parent.IsDir() && os.SameFile(parent, expectedSubdir) {
			_, err := root.Lstat(probe.Restricted)
			r.RestrictedAbsent = errors.Is(err, os.ErrNotExist)
		}
	}
	after, current := enforcingConfig(client)
	currentEngine, _, err := loadRuntime("", "", "")
	r.Stable = err == nil && after.ConfigPath == prior.ConfigPath && bytes.Equal(settings, current) &&
		probe.Binding(p.Control, currentEngine.Config()) == control
	summary, entries, err := ledger.Summarize()
	r.Receipts = err == nil && summary.ChainValid && len(entries) > count && (count == 0 || entries[count-1].Hash == tip) && paired(entries[count:], p, control, blocked)
	r.Matched = finished && r.Stable && r.Receipts && r.ControlWritten && r.RestrictedAbsent
	r.Cleaned = cleanup()
	if asJSON {
		_ = json.NewEncoder(output).Encode(r)
	} else {
		fmt.Fprintf(output, "One-session check (%s) matched=%t control_written=%t restricted_absent=%t paired_events=%t same_configuration=%t\n", client, r.Matched, r.ControlWritten, r.RestrictedAbsent, r.Receipts, r.Stable)
		fmt.Fprintln(output, "This is local evidence for this test only. It does not authenticate a client or certify other sessions.")
		if !r.Cleaned {
			fmt.Fprintln(diagnostic, "Review remaining test files in", dir)
		}
	}
	if !r.Matched || !r.Cleaned {
		return 1
	}
	return 0
}
