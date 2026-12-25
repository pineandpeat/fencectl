package redact

import (
	"strings"
	"testing"
)

func TestRedactStripsAllMajorCredentialTypes(t *testing.T) {
	sample := strings.Join([]string{
		"OPENAI=sk-proj-1234567890abcdefghijklmnop",
		"ANTHROPIC=sk-ant-api03-1234567890abcdefghijklmnop",
		"GH=ghp_1234567890abcdefghijklmnopqrstuvwxyz",
		"AWS=AKIAIOSFODNN7EXAMPLE",
		"DB=postgres://admin:supersecret@db.internal:5432/app",
		"AUTH=Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"SAFE=https://github.com/pineandpeat/fencectl",
	}, "\n")

	res := Text(sample)
	if res.Total != 6 {
		t.Fatalf("expected 6 redacted secrets, got %d (%+v)", res.Total, res.Matches)
	}
	for _, leaked := range []string{"sk-proj-", "sk-ant-", "ghp_1234", "AKIAIOSFODNN7EXAMPLE", "supersecret", "dozjgNry"} {
		if strings.Contains(res.Text, leaked) {
			t.Errorf("secret %q still present after redaction:\n%s", leaked, res.Text)
		}
	}
	if !strings.Contains(res.Text, "https://github.com/pineandpeat/fencectl") {
		t.Error("benign URL was unexpectedly modified")
	}
}
