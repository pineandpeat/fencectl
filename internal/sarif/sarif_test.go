package sarif

import (
	"encoding/json"
	"testing"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestSARIFOutputStructure(t *testing.T) {
	raw, err := MarshalJSONIndent("0.1.0", []policy.Finding{
		{
			RuleID:      "injection/unicode-tag-smuggling",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "Invisible Unicode Tag steganography",
			Reason:      "detected hidden tags",
			File:        "AGENTS.md",
			Line:        3,
			Remediation: "strip tags",
		},
	})
	if err != nil {
		t.Fatalf("MarshalJSONIndent: %v", err)
	}
	var log Log
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatalf("unmarshal sarif: %v", err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 {
		t.Fatalf("unexpected sarif log: %+v", log)
	}
	if log.Runs[0].Results[0].Level != "error" {
		t.Fatalf("expected error level, got %q", log.Runs[0].Results[0].Level)
	}
}
