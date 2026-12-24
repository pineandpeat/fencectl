package diffgate

import "testing"

func TestInspectUnifiedDiffCatchesSecretsTestTamperingAndTLSRegression(t *testing.T) {
	patch := `diff --git a/src/client.go b/src/client.go
--- a/src/client.go
+++ b/src/client.go
@@ -10,2 +10,5 @@
+const apiKey = "sk-proj-1234567890abcdefghijklmnop"
+tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
diff --git a/src/auth_test.ts b/src/auth_test.ts
--- a/src/auth_test.ts
+++ b/src/auth_test.ts
@@ -40,1 +40,3 @@
+// @ts-ignore
+it.skip("validates expired JWT tokens", () => {})
`
	rep := InspectUnifiedDiff(patch)
	if rep.FilesChanged != 2 {
		t.Fatalf("expected 2 files changed, got %d", rep.FilesChanged)
	}

	got := make(map[string]bool)
	for _, f := range rep.Findings {
		got[f.RuleID] = true
	}

	for _, want := range []string{
		"diff/secret-openai-key",
		"diff/tls-verify-disabled",
		"diff/typecheck-suppression",
		"diff/test-skip-added",
	} {
		if !got[want] {
			t.Errorf("missing expected diff-gate rule %q; got %+v", want, got)
		}
	}
}
