package diffgate

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLinesBeginningWithPlusAreContentInsideHunks(t *testing.T) {
	patch := "--- a/tests/review notes.ts\n+++ b/tests/review notes.ts\t\n@@ -7,2 +7,4 @@\n context\n--- removed\n+++ counter // @ts-ignore\n+++ other\n+it.skip('review fixture')\n"
	report := InspectUnifiedDiff(patch)
	if report.FilesChanged != 1 || report.LinesAdded != 3 || len(report.Findings) != 2 {
		t.Fatalf("lost hunk data or invented files: %+v", report)
	}
	for i, f := range report.Findings {
		if f.File != "tests/review notes.ts" || f.Line != []int{8, 10}[i] {
			t.Errorf("wrong target %s:%d", f.File, f.Line)
		}
	}
}

func TestQuotedHeadersAndNonGitPrefixes(t *testing.T) {
	patch := "--- /dev/null\n+++ \"b/\\346\\265\\213\\350\\257\\225 file.ts\"\n@@ -0,0 +1 @@\n+// @ts-ignore\n" +
		"--- a/old.md\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n" +
		"--- /dev/null\n+++ /dev/null-notes.md\t2026-01-01\n@@ -0,0 +5 @@\n+note\u202esample\n"
	r := InspectUnifiedDiff(patch)
	if r.FilesChanged != 2 || r.LinesAdded != 2 || len(r.Findings) < 2 {
		t.Fatalf("bad counters: %+v", r)
	}
	if r.Findings[0].File != "测试 file.ts" || r.Findings[1].File != "/dev/null-notes.md" || r.Findings[1].Line != 5 {
		t.Fatalf("locations: %+v", r.Findings)
	}
	raw, err := json.Marshal(r)
	if err != nil || strings.Contains(string(raw), "sample") {
		t.Error("rendered private added text")
	}
}
