package sarif

import (
	"encoding/json"
	"net/url"
	"sort"

	"github.com/pineandpeat/fencectl/internal/policy"
)

// Log represents a SARIF 2.1.0 report compatible with GitHub Code Scanning.
type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run is a single tool execution inside a SARIF log.
type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

// Tool describes the analyzer producing findings.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver identifies fencectl and its triggered rules.
type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri"`
	Rules          []Rule `json:"rules,omitempty"`
}

// Rule describes a SARIF rule definition.
type Rule struct {
	ID               string  `json:"id"`
	ShortDescription Message `json:"shortDescription"`
	Help             Message `json:"help,omitempty"`
}

// Result is a single SARIF finding.
type Result struct {
	RuleID    string     `json:"ruleId"`
	Level     string     `json:"level"`
	Message   Message    `json:"message"`
	Locations []Location `json:"locations,omitempty"`
}

// Message wraps text in SARIF format.
type Message struct {
	Text string `json:"text"`
}

// Location locates a finding in a file/line.
type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

// PhysicalLocation identifies artifact path and line number.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

// ArtifactLocation holds the repository-relative file URI.
type ArtifactLocation struct {
	URI string `json:"uri"`
}

// Region specifies the 1-based line number.
type Region struct {
	StartLine int `json:"startLine"`
}

// FromFindings converts fencectl findings into a valid SARIF 2.1.0 document.
func FromFindings(version string, findings []policy.Finding) Log {
	ruleMap := make(map[string]Rule)
	results := make([]Result, 0, len(findings))

	for _, f := range findings {
		if _, exists := ruleMap[f.RuleID]; !exists {
			ruleMap[f.RuleID] = Rule{
				ID:               f.RuleID,
				ShortDescription: Message{Text: f.Title},
				Help:             Message{Text: f.Remediation},
			}
		}

		res := Result{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: Message{Text: f.Title + ": " + f.Reason},
		}
		if f.File != "" {
			// Git paths are literal bytes. Escape delimiters and keep a colon
			// in the first component from becoming a URI scheme.
			artifact := url.URL{Path: f.File}
			loc := Location{
				PhysicalLocation: PhysicalLocation{
					ArtifactLocation: ArtifactLocation{URI: artifact.String()},
				},
			}
			if f.Line > 0 {
				loc.PhysicalLocation.Region = &Region{StartLine: f.Line}
			}
			res.Locations = []Location{loc}
		}
		results = append(results, res)
	}

	rules := make([]Rule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	return Log{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []Run{
			{
				Tool: Tool{
					Driver: Driver{
						Name:           "fencectl",
						Version:        version,
						InformationURI: "https://github.com/pineandpeat/fencectl",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
}

// MarshalJSONIndent serializes findings to indented SARIF 2.1.0 JSON bytes.
func MarshalJSONIndent(version string, findings []policy.Finding) ([]byte, error) {
	return json.MarshalIndent(FromFindings(version, findings), "", "  ")
}

func sarifLevel(sev policy.Severity) string {
	switch sev {
	case policy.SeverityCritical, policy.SeverityHigh:
		return "error"
	case policy.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
