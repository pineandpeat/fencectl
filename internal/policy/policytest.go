package policy

import (
	"fmt"
	"strings"
)

// TestCase defines a single declarative policy assertion for `fencectl policy test`.
type TestCase struct {
	Name       string         `yaml:"name" json:"name"`
	Command    string         `yaml:"command,omitempty" json:"command,omitempty"`
	Tool       string         `yaml:"tool,omitempty" json:"tool,omitempty"`
	Args       map[string]any `yaml:"args,omitempty" json:"args,omitempty"`
	Expect     string         `yaml:"expect" json:"expect"` // allow | confirm | deny | blocked
	ExpectRule string         `yaml:"expect_rule,omitempty" json:"expect_rule,omitempty"`
}

// TestSuite wraps a YAML list of declarative policy test cases.
type TestSuite struct {
	Tests []TestCase `yaml:"tests" json:"tests"`
}

// TestResult holds the execution outcome of one policy test case.
type TestResult struct {
	Name     string `json:"name"`
	Passed   bool   `json:"passed"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	RuleHit  string `json:"rule_hit,omitempty"`
	Message  string `json:"message,omitempty"`
}

// TestReport summarizes a `fencectl policy test` run.
type TestReport struct {
	Total   int          `json:"total"`
	Passed  int          `json:"passed"`
	Failed  int          `json:"failed"`
	Results []TestResult `json:"results"`
}

// LoadTestSuite reads YAML test cases from `path`.
func LoadTestSuite(path string) (*TestSuite, error) {
	var suite TestSuite
	if err := loadDocument(path, &suite); err != nil {
		return nil, fmt.Errorf("load policy test file: %w", err)
	}
	if len(suite.Tests) == 0 {
		return nil, fmt.Errorf("expected at least one policy test")
	}
	for i, tc := range suite.Tests {
		command, tool := strings.TrimSpace(tc.Command) != "", strings.TrimSpace(tc.Tool) != ""
		if command == tool || (command && tc.Args != nil) {
			return nil, fmt.Errorf("test %d must specify one command or a tool with optional args", i+1)
		}
		switch strings.ToLower(strings.TrimSpace(tc.Expect)) {
		case "allow", "confirm", "deny", "blocked":
		default:
			return nil, fmt.Errorf("test %d requires expect to be allow, confirm, deny or blocked", i+1)
		}
	}
	return &suite, nil
}

// RunTestSuite evaluates every declarative test case against `engine`.
func RunTestSuite(engine *Engine, suite *TestSuite) *TestReport {
	rep := &TestReport{
		Total: len(suite.Tests),
	}
	for i, tc := range suite.Tests {
		name := strings.TrimSpace(tc.Name)
		if name == "" {
			name = fmt.Sprintf("case-%d", i+1)
		}

		var dec Decision
		if strings.TrimSpace(tc.Tool) != "" {
			dec = engine.EvaluateToolCall(tc.Tool, tc.Args)
		} else {
			dec = engine.EvaluateCommand(tc.Command)
		}

		exp := strings.ToLower(strings.TrimSpace(tc.Expect))
		actual := string(dec.Action)
		actionOK := false
		switch exp {
		case "allow", "confirm", "deny":
			actionOK = actual == exp
		case "blocked":
			actionOK = dec.Action == ActionDeny || dec.Action == ActionConfirm
		default:
			actionOK = false
		}

		ruleOK := true
		var hitRules []string
		for _, f := range dec.Findings {
			hitRules = append(hitRules, f.RuleID)
		}
		if tc.ExpectRule != "" {
			ruleOK = false
			for _, id := range hitRules {
				if strings.EqualFold(id, tc.ExpectRule) {
					ruleOK = true
					break
				}
			}
		}

		res := TestResult{
			Name:     name,
			Passed:   actionOK && ruleOK,
			Expected: exp,
			Actual:   actual,
			RuleHit:  strings.Join(hitRules, ","),
		}
		if !actionOK {
			res.Message = fmt.Sprintf("expected action %q, got %q", exp, actual)
		} else if !ruleOK {
			res.Message = fmt.Sprintf("expected rule %q, got [%s]", tc.ExpectRule, strings.Join(hitRules, ", "))
		}

		if res.Passed {
			rep.Passed++
		} else {
			rep.Failed++
		}
		rep.Results = append(rep.Results, res)
	}
	return rep
}
