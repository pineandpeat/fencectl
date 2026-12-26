package sarif

import (
	"net/url"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestStableRulesAndRepositoryURIs(t *testing.T) {
	const path = "src/测试 #12?100%.go"
	findings := []policy.Finding{
		{RuleID: "z/notice", File: path, Line: 7, Severity: policy.SeverityLow},
		{RuleID: "a/review", File: "reports/helper.go", Severity: policy.SeverityMedium},
		{RuleID: "z/notice", File: "sample:config.yml", Severity: policy.SeverityHigh},
		{RuleID: "a/review", Severity: policy.SeverityLow},
	}
	run := FromFindings("dev", findings).Runs[0]
	rules := run.Tool.Driver.Rules
	if len(rules) != 2 || rules[0].ID != "a/review" || rules[1].ID != "z/notice" || len(run.Results) != 4 {
		t.Fatalf("unexpected run: %+v", run)
	}
	for i, want := range []string{"note", "warning", "error", "note"} {
		result := run.Results[i]
		if result.Level != want {
			t.Errorf("%d: got %s", i, result.Level)
		}
		if i == 3 {
			if len(result.Locations) != 0 {
				t.Error("invented a path for a repository-wide finding")
			}
			continue
		}
		loc := result.Locations[0].PhysicalLocation
		if (i == 0 && (loc.Region == nil || loc.Region.StartLine != 7)) || (i > 0 && loc.Region != nil) {
			t.Error("invalid region")
		}
		uri := loc.ArtifactLocation.URI
		parsed, err := url.Parse(uri)
		if err != nil || parsed.IsAbs() || parsed.RawQuery != "" || parsed.Fragment != "" || strings.TrimPrefix(parsed.Path, "./") != findings[i].File || strings.ContainsAny(uri, " #?测试") {
			t.Errorf("%q does not identify %q as a relative URI", uri, findings[i].File)
		}
		if i == 1 && uri != "reports/helper.go" {
			t.Errorf("unexpected rewrite of simple path %q", uri)
		}
	}
}
