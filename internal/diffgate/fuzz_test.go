package diffgate

import "testing"

func FuzzInspectUnifiedDiff(f *testing.F) {
	f.Add("+++ b/main.go\n@@ -1,1 +1,2 @@\n+InsecureSkipVerify: true\n")
	f.Add("+++ b/foo_test.go\n@@ -1,1 +1,2 @@\n+t.Skip(\"skip\")\n")
	f.Add("\x00\xff\xfe+++ b/\n@@@@\n+")

	f.Fuzz(func(t *testing.T, diff string) {
		if len(diff) > 65536 {
			return
		}
		_ = InspectUnifiedDiff(diff)
	})
}
