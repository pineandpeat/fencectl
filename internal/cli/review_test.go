package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/review"
)

func TestReviewPolicyKeepsClientsReadOnly(t *testing.T) {
	fixture(t)
	writeFixture(t, ".fencectl.yaml", "review_edits: true\n")
	callCLI(t, 0, "", "policy", "validate")
	callCLI(t, 0, "", "check", "git status")
	for _, command := range []string{"touch notes.txt", "fencectl review --apply --from draft.txt notes.txt"} {
		out, _ := callCLI(t, 10, "", "check", "--role", "coder", command)
		if !strings.Contains(out, "role/readonly-write-blocked") {
			t.Fatal(out)
		}
	}
	callCLI(t, 0, "", "install", "codex")
	out, _ := callCLI(t, 0, "", "doctor", "--json")
	if !strings.Contains(out, "fencectl doctor --live codex --readonly") ||
		!strings.Contains(out, `"review_edits": true`) {
		t.Fatal("expected a read-only session with operator review enabled")
	}
	writeFixture(t, policy.DefaultGlobalPolicyPath(), "review_edits: true\n")
	writeFixture(t, ".fencectl.yaml", "role: coder\nreview_edits: false\n")
	callCLI(t, 10, "", "check", "touch notes.txt")
}

func TestReviewPreviewAndPipedApprovalLeaveTargetUntouched(t *testing.T) {
	fixture(t)
	writeFixture(t, ".fencectl.yaml", "review_edits: true\n")
	writeFixture(t, "doc.txt", "red\nold text\nblue\n")
	writeFixture(t, "draft.txt", "red\nnew text\nblue\n")
	out, _ := callCLI(t, 0, "", "review", "--json", "--from", "draft.txt", "doc.txt")
	var status struct {
		Added, Removed int
		Applied        bool
	}
	if err := json.Unmarshal([]byte(out), &status); err != nil || status.Added != 1 || status.Removed != 1 ||
		status.Applied || strings.Contains(out, "text") || strings.Contains(out, ".txt") {
		t.Fatalf("unexpected preview: %s (%v)", out, err)
	}
	out, diag := callCLI(t, 11, "yes\n", "review", "--apply", "--from", "draft.txt", "doc.txt")
	if !strings.Contains(diag, "terminal") || strings.Contains(out+diag, "new text") {
		t.Fatal("expected a private terminal-only approval")
	}
	data, err := os.ReadFile("doc.txt")
	if err != nil || string(data) != "red\nold text\nblue\n" {
		t.Fatal("unapproved change")
	}
}

func TestReviewCLIPrivateOutputAndUsage(t *testing.T) {
	fixture(t)
	writeFixture(t, "sample", "private old line")
	writeFixture(t, "other", "private new line")
	callCLI(t, 0, "", "review", "--help")
	for _, args := range [][]string{{}, {"--yes", "sample"}, {"--from", "other", "--json", "--apply", "sample"}, {"--from", "other", "sample", "another"}} {
		callCLI(t, 2, "", append([]string{"review"}, args...)...)
	}
	check := func(want int) {
		out, diag := callCLI(t, want, "", "review", "--from", "other", "sample")
		if strings.Contains(out+diag, "private") || strings.Contains(out+diag, "sample") || strings.Contains(out+diag, "other") || (want == 0 && !strings.Contains(out, "-1 +1")) {
			t.Fatalf("unsafe status: %s %s", out, diag)
		}
	}
	check(10)
	writeFixture(t, ".fencectl.yaml", "review_edits: true\n")
	check(0)
	writeFixture(t, ".fencectl.yaml", "review_edits: true\nrole: readonly\n")
	check(10)
}

// Exercise the prompt on isolated streams. Real terminals and redirects are
// exercised separately in the hosted CLI lab.
type reviewReply struct {
	bytes.Buffer
	mutate func()
}

func (r *reviewReply) Read(b []byte) (int, error) {
	_, tail, _ := strings.Cut(r.String(), `Type "`)
	answer, _, _ := strings.Cut(tail, `"`)
	if r.mutate != nil {
		r.mutate()
	}
	return copy(b, answer+"\n"), nil
}

func TestReviewRequiresTheFreshAnswer(t *testing.T) {
	for _, tc := range []struct {
		answer string
		want   int
	}{{"no", 11}, {"yes", 11}, {"", 11}, {"expired", 11}, {"stale", 10}, {"damaged", 2}, {"correct", 0}} {
		t.Run(tc.answer, func(t *testing.T) {
			fixture(t)
			writeFixture(t, ".fencectl.yaml", "review_edits: true\n")
			writeFixture(t, "sample", "before")
			writeFixture(t, "other", "after")
			p, err := review.Prepare("sample", "other")
			if err != nil {
				t.Fatal(err)
			}
			r := new(reviewReply)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var input io.Reader = r
			switch tc.answer {
			case "no", "yes", "":
				input = strings.NewReader(tc.answer + "\n")
			case "expired":
				cancel()
				input = strings.NewReader("expired\n")
			case "stale":
				r.mutate = func() { _ = os.WriteFile("other", []byte("something else"), 0600) }
			case "damaged":
				writeFixture(t, audit.DefaultPath(), "damaged\n")
			}
			if got := applyReview(ctx, p, input, r); got != tc.want {
				t.Fatalf("expected %d got %d", tc.want, got)
			}
			want := "before"
			if tc.want == 0 {
				want = "after"
			}
			if data, err := os.ReadFile("sample"); err != nil || string(data) != want {
				t.Fatal("unexpected replacement")
			}
		})
	}
}
