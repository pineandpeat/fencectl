package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pineandpeat/fencectl/internal/ast"
	"gopkg.in/yaml.v3"
)

// Action defines what fencectl should do when a rule matches.
type Action string

const (
	ActionAllow   Action = "allow"
	ActionConfirm Action = "confirm"
	ActionDeny    Action = "deny"
)

// Severity levels for policy and scanner findings.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Finding describes a single rule hit across AST, repo scan, MCP guard, or diff gate.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Action      Action   `json:"action"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Reason      string   `json:"reason"`
	Command     string   `json:"command,omitempty"`
	File        string   `json:"file,omitempty"`
	Line        int      `json:"line,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
}

// Decision is the final fail-closed evaluation outcome.
type Decision struct {
	Action   Action    `json:"action"`
	Findings []Finding `json:"findings,omitempty"`
	Command  string    `json:"command"`
	Parsed   int       `json:"parsed_commands"`
}

// CustomRule allows users to declare additional YAML policy rules.
type CustomRule struct {
	ID           string   `yaml:"id"`
	Title        string   `yaml:"title"`
	Action       Action   `yaml:"action"`
	Severity     Severity `yaml:"severity"`
	Commands     []string `yaml:"commands,omitempty"`
	RequireFlags []string `yaml:"require_flags,omitempty"`
	ArgRegex     string   `yaml:"arg_regex,omitempty"`
	PathPrefixes []string `yaml:"path_prefixes,omitempty"`
	Reason       string   `yaml:"reason"`
	Remediation  string   `yaml:"remediation,omitempty"`
}

// Config represents a `.fencectl.yaml` configuration file.
type Config struct {
	Version        int          `yaml:"version"`
	Profile        string       `yaml:"profile,omitempty"`
	DefaultAction  Action       `yaml:"default_action"`
	FailClosed     bool         `yaml:"fail_closed"`
	StrictConfirm  bool         `yaml:"strict_confirm,omitempty"`
	WorkspaceRoot  string       `yaml:"workspace_root,omitempty"`
	DisabledPacks  []string     `yaml:"disabled_packs,omitempty"`
	DisabledRules  []string     `yaml:"disabled_rules,omitempty"`
	ProtectedPaths []string     `yaml:"protected_paths,omitempty"`
	AuditLogPath   string       `yaml:"audit_log_path,omitempty"`
	LockFilePath   string       `yaml:"lock_file_path,omitempty"`
	CustomRules    []CustomRule `yaml:"custom_rules,omitempty"`
}

// DefaultConfig returns a hardened fail-closed default policy.
func DefaultConfig() *Config {
	return &Config{
		Version:       1,
		DefaultAction: ActionAllow,
		FailClosed:    true,
		LockFilePath:  ".fencectl.lock",
		ProtectedPaths: []string{
			".env",
			".env.*",
			"~/.ssh",
			"~/.aws",
			"~/.gnupg",
			"~/.npmrc",
			"~/.netrc",
			".github/workflows",
			".claude/settings.json",
			".codex/hooks.json",
			".gemini/settings.json",
			".cursor/hooks.json",
			".pi/extensions",
		},
	}
}

// LoadConfig loads a YAML policy file or auto-discovers `.fencectl.yaml`.
func LoadConfig(path string) (*Config, error) {
	cfg := DefaultConfig()
	if path == "" {
		if _, err := os.Stat(".fencectl.yaml"); err == nil {
			path = ".fencectl.yaml"
		} else {
			return cfg, nil
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy config %q: %w", path, err)
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse policy config %q: %w", path, err)
	}
	if cfg.DefaultAction == "" {
		cfg.DefaultAction = ActionAllow
	}
	if cfg.LockFilePath == "" {
		cfg.LockFilePath = ".fencectl.lock"
	}
	return cfg, nil
}

// Engine evaluates shell commands and tool calls against policy.
type Engine struct {
	cfg           *Config
	disabledPacks map[string]bool
	disabledRules map[string]bool
	compiledRules []compiledCustomRule
}

type compiledCustomRule struct {
	rule  CustomRule
	regex *regexp.Regexp
}

// NewEngine builds an evaluator from Config.
func NewEngine(cfg *Config) (*Engine, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	if err := cfg.ApplyProfile(); err != nil {
		return nil, err
	}
	e := &Engine{
		cfg:           cfg,
		disabledPacks: make(map[string]bool),
		disabledRules: make(map[string]bool),
	}
	for _, p := range cfg.DisabledPacks {
		e.disabledPacks[strings.ToLower(strings.TrimSpace(p))] = true
	}
	for _, r := range cfg.DisabledRules {
		e.disabledRules[strings.ToLower(strings.TrimSpace(r))] = true
	}
	for _, cr := range cfg.CustomRules {
		var re *regexp.Regexp
		if cr.ArgRegex != "" {
			var err error
			re, err = regexp.Compile(cr.ArgRegex)
			if err != nil {
				return nil, fmt.Errorf("compile arg_regex for rule %q: %w", cr.ID, err)
			}
		}
		if cr.Action == "" {
			cr.Action = ActionDeny
		}
		if cr.Severity == "" {
			cr.Severity = SeverityHigh
		}
		e.compiledRules = append(e.compiledRules, compiledCustomRule{rule: cr, regex: re})
	}
	return e, nil
}

// Config returns the active configuration.
func (e *Engine) Config() *Config { return e.cfg }

// EvaluateCommand parses a shell command with the AST analyzer and applies all rules.
func (e *Engine) EvaluateCommand(command string) Decision {
	analysis := ast.Analyze(command)
	dec := Decision{
		Action:  e.cfg.DefaultAction,
		Command: command,
		Parsed:  len(analysis.Commands),
	}

	if analysis.ParseErr != nil {
		action := ActionConfirm
		if e.cfg.FailClosed {
			action = ActionDeny
		}
		dec.Findings = append(dec.Findings, Finding{
			RuleID:      "core/parse-error",
			Action:      action,
			Severity:    SeverityHigh,
			Title:       "Unparseable shell syntax (fail-closed)",
			Reason:      analysis.ParseErr.Error(),
			Command:     command,
			Remediation: "Provide valid POSIX/Bash syntax without malformed quoting or escaping.",
		})
		dec.Action = MaxAction(dec.Action, action)
		return dec
	}

	for _, f := range e.evaluateBuiltins(analysis) {
		if e.isRuleDisabled(f.RuleID) {
			continue
		}
		if e.cfg.StrictConfirm && f.Action == ActionConfirm {
			f.Action = ActionDeny
		}
		dec.Findings = append(dec.Findings, f)
		dec.Action = MaxAction(dec.Action, f.Action)
	}

	for _, f := range e.evaluateCustomRules(analysis) {
		if e.isRuleDisabled(f.RuleID) {
			continue
		}
		if e.cfg.StrictConfirm && f.Action == ActionConfirm {
			f.Action = ActionDeny
		}
		dec.Findings = append(dec.Findings, f)
		dec.Action = MaxAction(dec.Action, f.Action)
	}

	return dec
}

// EvaluateToolCall inspects a structured tool invocation from any AI agent hook or MCP server.
func (e *Engine) EvaluateToolCall(toolName string, args map[string]any) Decision {
	dec := Decision{
		Action:  e.cfg.DefaultAction,
		Command: fmt.Sprintf("tool:%s", toolName),
	}
	lowerTool := strings.ToLower(toolName)

	for k, v := range args {
		s, ok := v.(string)
		if !ok || strings.TrimSpace(s) == "" {
			continue
		}
		lk := strings.ToLower(k)
		if isCommandParam(lk, lowerTool) {
			sub := e.EvaluateCommand(s)
			dec.Parsed += sub.Parsed
			for _, f := range sub.Findings {
				dec.Findings = append(dec.Findings, f)
				dec.Action = MaxAction(dec.Action, f.Action)
			}
		}
		if isPathParam(lk, lowerTool) {
			if isWriteTool(lowerTool) && e.cfg.WorkspaceRoot != "" && isOutsideWorkspace(s, e.cfg.WorkspaceRoot) {
				f := Finding{
					RuleID:      "fs/workspace-jail-escape",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Agent tool write escapes configured workspace root",
					Reason:      fmt.Sprintf("tool %q targets %q which resolves outside workspace_root %q", toolName, s, e.cfg.WorkspaceRoot),
					Command:     fmt.Sprintf("%s(%s=%s)", toolName, k, s),
					File:        s,
					Remediation: "Restrict agent file modifications strictly inside workspace_root.",
				}
				dec.Findings = append(dec.Findings, f)
				dec.Action = MaxAction(dec.Action, f.Action)
			}
		}
		if isPathParam(lk, lowerTool) && isSensitivePath(s, e.cfg.ProtectedPaths) {
			if isWriteTool(lowerTool) {
				f := Finding{
					RuleID:      "tool/protected-path-write",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Agent tool write to protected path",
					Reason:      fmt.Sprintf("tool %q attempted to modify protected path %q", toolName, s),
					Command:     fmt.Sprintf("%s(%s=%s)", toolName, k, s),
					File:        s,
					Remediation: "Keep edits within allowed workspace files; do not alter credentials, hooks, or CI workflows autonomously.",
				}
				dec.Findings = append(dec.Findings, f)
				dec.Action = MaxAction(dec.Action, f.Action)
			} else if isSecretFile(s) {
				f := Finding{
					RuleID:      "tool/secret-file-read",
					Action:      ActionConfirm,
					Severity:    SeverityHigh,
					Title:       "Agent tool access to secret file",
					Reason:      fmt.Sprintf("tool %q attempted to read sensitive secret file %q", toolName, s),
					Command:     fmt.Sprintf("%s(%s=%s)", toolName, k, s),
					File:        s,
					Remediation: "Avoid loading raw credentials into LLM context; use .env.example or redacted values.",
				}
				dec.Findings = append(dec.Findings, f)
				dec.Action = MaxAction(dec.Action, f.Action)
			}
		}
	}

	return dec
}

func (e *Engine) evaluateCustomRules(a *ast.Analysis) []Finding {
	var out []Finding
	for _, cr := range e.compiledRules {
		for _, cmd := range a.Commands {
			if len(cr.rule.Commands) > 0 && !containsString(cr.rule.Commands, cmd.Name) {
				continue
			}
			flagsOK := true
			for _, rf := range cr.rule.RequireFlags {
				if !cmd.Flags[rf] {
					flagsOK = false
					break
				}
			}
			if !flagsOK {
				continue
			}
			if cr.regex != nil && !cr.regex.MatchString(strings.Join(cmd.Args, " ")) {
				continue
			}
			if len(cr.rule.PathPrefixes) > 0 {
				pathHit := false
				for _, arg := range cmd.PositionalArgs() {
					for _, pref := range cr.rule.PathPrefixes {
						if strings.HasPrefix(arg, pref) {
							pathHit = true
							break
						}
					}
				}
				if !pathHit {
					continue
				}
			}
			out = append(out, Finding{
				RuleID:      cr.rule.ID,
				Action:      cr.rule.Action,
				Severity:    cr.rule.Severity,
				Title:       cr.rule.Title,
				Reason:      cr.rule.Reason,
				Command:     cmd.Raw,
				Remediation: cr.rule.Remediation,
			})
		}
	}
	return out
}

func (e *Engine) isRuleDisabled(ruleID string) bool {
	lower := strings.ToLower(ruleID)
	if e.disabledRules[lower] {
		return true
	}
	if slash := strings.IndexByte(lower, '/'); slash > 0 {
		if e.disabledPacks[lower[:slash]] {
			return true
		}
	}
	return false
}

// MaxAction returns the stricter of two actions (deny > confirm > allow).
func MaxAction(a, b Action) Action {
	rank := func(x Action) int {
		switch x {
		case ActionDeny:
			return 3
		case ActionConfirm:
			return 2
		case ActionAllow:
			return 1
		default:
			return 0
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func isCommandParam(param, tool string) bool {
	if param == "command" || param == "commandline" || param == "cmd" || param == "script" || param == "shell_command" {
		return true
	}
	if (strings.Contains(tool, "bash") || strings.Contains(tool, "shell") || strings.Contains(tool, "exec") || strings.Contains(tool, "terminal") || strings.Contains(tool, "run_command")) &&
		(param == "input" || param == "code") {
		return true
	}
	return false
}

func isPathParam(param, _ string) bool {
	return param == "path" || param == "file_path" || param == "filepath" || param == "target" || param == "filename" || param == "targetfile"
}

func isWriteTool(tool string) bool {
	return strings.Contains(tool, "write") || strings.Contains(tool, "edit") || strings.Contains(tool, "replace") || strings.Contains(tool, "delete") || strings.Contains(tool, "remove") || strings.Contains(tool, "patch")
}

func isSensitivePath(p string, protected []string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(p))
	base := filepath.Base(cleaned)
	if isSecretFile(cleaned) {
		return true
	}
	for _, pat := range protected {
		norm := strings.TrimPrefix(pat, "~/")
		if strings.HasPrefix(cleaned, pat) || strings.Contains(cleaned, "/"+norm) || cleaned == norm {
			return true
		}
		if matched, _ := filepath.Match(pat, base); matched {
			return true
		}
	}
	return false
}
