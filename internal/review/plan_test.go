package review

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
)

const (
	project = ".fencectl.yaml"
	base    = "review_edits: true\n"
	target  = "docs/intro.txt"
	draft   = "proposal.txt"
	oldText = "keep\nbefore\nfooter\n"
	newText = "keep\nafter\nfooter\n"
)

func write(t *testing.T, name, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func assertText(t *testing.T, name, want string) {
	t.Helper()
	text, err := os.ReadFile(name)
	if err != nil || string(text) != want {
		t.Fatalf("unexpected contents for %s: %v", name, err)
	}
}

func setup(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("FENCECTL_AUDIT_COMMANDS", "redacted")
	root := filepath.Join(home, "example")
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	write(t, project, base)
	write(t, target, oldText)
	write(t, draft, newText)
}

func prepare(t *testing.T) *Plan {
	t.Helper()
	p, err := Prepare(target, draft)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOneApprovalOneReplacement(t *testing.T) {
	setup(t)
	if err := os.Chmod(target, 0640); err != nil {
		t.Fatal(err)
	}
	// Windows can resolve a path-based Stat's identity lazily on SameFile.
	// Capture the original ID from an open handle before replacing its name.
	original, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	before, err := original.Stat()
	closeErr := original.Close()
	if err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	p := prepare(t)
	if s := p.Summary(); s != (Summary{Removed: 1, Added: 1}) || !strings.Contains(p.Preview(), "- 2 \"before\\n\"\n+ 2 \"after\\n\"\n") || strings.Contains(p.Preview(), "footer") {
		t.Fatal("preview did not show the exact changed span")
	}
	if _, err := os.Stat(audit.DefaultPath()); !os.IsNotExist(err) {
		t.Fatal("preview wrote to ledger")
	}
	if p.Apply(nil) != ErrDeclined || p.Apply(func(string) bool { return false }) != ErrDeclined {
		t.Fatal("missing approval")
	}
	assertText(t, target, oldText)
	if err := p.Apply(func(display string) bool {
		assertText(t, target, oldText)
		return display == p.Preview()
	}); err != nil {
		t.Fatal(err)
	}
	assertText(t, target, newText)
	assertText(t, draft, newText)
	assertText(t, project, base)
	after, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if before.Mode() != after.Mode() {
		t.Fatalf("expected permissions %v, got %v", before.Mode(), after.Mode())
	}
	if os.SameFile(before, after) {
		t.Fatal("the original file was overwritten in place")
	}
	if p.Apply(func(string) bool { return true }) != ErrStale {
		t.Fatal("replayed a prior approval")
	}
	entries, err := audit.Open("").VerifiedEntries()
	if err != nil || len(entries) != 2 || entries[0].Source != "cli:review:approved" || entries[1].Source != "cli:review:applied" || entries[0].ExitCode != nil || entries[1].ExitCode == nil || *entries[1].ExitCode != 0 {
		t.Fatal("incomplete approval evidence")
	}
	data, err := os.ReadFile(audit.DefaultPath())
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"proposal.txt", "intro.txt", "before", "after", "footer"} {
		if strings.Contains(string(data), value) {
			t.Fatal("content or path leaked to ledger")
		}
	}
	assertClean(t)
}

func assertClean(t *testing.T) {
	t.Helper()
	if matches, err := filepath.Glob("docs/.fencectl-review-*"); err != nil || len(matches) != 0 {
		t.Fatal("staging file left behind")
	}
}

func TestReviewRejectsStalePlan(t *testing.T) {
	for _, change := range []string{"target", "draft", "recreated", "mode", "policy", "user", "invalid", "directory", "moved"} {
		t.Run(change, func(t *testing.T) {
			setup(t)
			p := prepare(t)
			want := oldText
			err := p.Apply(func(string) bool {
				switch change {
				case "target":
					want = "an independent edit\n"
					write(t, target, want)
				case "draft":
					write(t, draft, "another version\n")
				case "recreated":
					if err := os.Rename(target, "was.txt"); err != nil {
						t.Fatal(err)
					}
					write(t, target, oldText)
				case "mode":
					if err := os.Chmod(target, 0400); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = os.Chmod(target, 0600) })
				case "policy":
					write(t, project, base+"profile: strict\n")
				case "user":
					write(t, policy.DefaultGlobalPolicyPath(), "role: reviewer\n")
				case "invalid":
					write(t, project, "bad: [\n")
				case "directory":
					if err := os.Rename("docs", "prior"); err != nil {
						t.Fatal(err)
					}
					write(t, target, oldText)
				case "moved":
					if err := os.Rename(draft, "saved.txt"); err != nil {
						t.Fatal(err)
					}
				}
				return true
			})
			if err != ErrStale {
				t.Fatalf("unexpected result: %v", err)
			}
			assertText(t, target, want)
			assertClean(t)
		})
	}
}

func TestConcurrentReviewCannotReuseSnapshot(t *testing.T) {
	setup(t)
	a := prepare(t)
	write(t, "second.txt", "another proposal\n")
	b, err := Prepare(target, "second.txt")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, p := range []*Plan{a, b} {
		wg.Go(func() { results <- p.Apply(func(string) bool { return true }) })
	}
	wg.Wait()
	got := map[error]int{}
	got[<-results]++
	got[<-results]++
	if got[nil] != 1 || got[ErrStale] != 1 {
		t.Fatalf("unexpected results: %v", got)
	}
	assertClean(t)
}

func TestRefuseBadInputsAndPolicy(t *testing.T) {
	setup(t)
	for _, pair := range [][2]string{{"missing", draft}, {target, "missing"}, {target, target}, {"docs", draft}, {project, draft}, {"../outside", draft}, {target, ".env"}, {"docs/../intro.txt", draft}, {target, "docs/.git/config"}, {target, "draft.txt:stream"}, {"docs//intro.txt", draft}, {" docs/intro.txt", draft}, {"docs/intro.txt.", draft}, {"docs/intro\r.txt", draft}} {
		if _, err := Prepare(pair[0], pair[1]); err != ErrPath {
			t.Errorf("bad path %q: %v", pair, err)
		}
	}
	for _, cfg := range []string{"", "review_edits: false\n", base + "role: readonly\n", base + "role: reviewer\n", base + "default_action: confirm\n", base + "protected_paths: [docs]\n", base + "protected_paths: [proposal.txt]\n", base + "workspace_root: docs\n", base + "mode: shadow\n", base + "unknown: [\n"} {
		write(t, project, cfg)
		if _, err := Prepare(target, draft); err != ErrPolicy {
			t.Errorf("unexpected result for %q: %v", cfg, err)
		}
	}
	write(t, project, base)
	write(t, "AGENTS.md", "instructions")
	if _, err := Prepare("AGENTS.md", draft); err != ErrPolicy {
		t.Fatal("policy confirm was weakened")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(target, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := Prepare(target, draft); err != ErrPath {
			t.Fatal("executable was eligible")
		}
	}
	assertText(t, target, oldText)
}

func TestRejectLinksAndPolicyAliases(t *testing.T) {
	setup(t)
	for _, field := range []string{"audit_log_path", "lock_file_path"} {
		for _, name := range []string{target, draft} {
			write(t, policy.DefaultGlobalPolicyPath(), field+": "+name+"\n")
			if _, err := Prepare(target, draft); err != ErrPath {
				t.Errorf("reserved %s: %v", field, err)
			}
		}
	}
	write(t, policy.DefaultGlobalPolicyPath(), base)
	if err := os.Link(target, "alias.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare("alias.txt", draft); err != ErrPath {
		t.Fatal("multiple links")
	}
	if err := os.Remove("alias.txt"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink("docs", "linked"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(draft, "another"); err != nil {
			t.Fatal(err)
		}
		for _, pair := range [][2]string{{"linked/intro.txt", draft}, {target, "another"}} {
			if _, err := Prepare(pair[0], pair[1]); err != ErrPath {
				t.Fatalf("link input: %v", err)
			}
		}
	}
	t.Chdir("docs")
	if _, err := Prepare("intro.txt", "second.txt"); err != ErrPath {
		t.Fatal("accepted subdirectory without the project policy")
	}
}

func TestAuditFailureBlocksWrite(t *testing.T) {
	setup(t)
	write(t, audit.DefaultPath(), "not a ledger\n")
	if err := prepare(t).Apply(func(string) bool { return true }); err != ErrAudit {
		t.Fatal(err)
	}
	assertText(t, target, oldText)
	assertClean(t)
}

func TestReviewContentAndBounds(t *testing.T) {
	setup(t)
	for _, test := range []struct {
		body string
		want error
	}{
		{oldText, ErrUnchanged}, {"bad\x00", ErrContent}, {"bad\xff", ErrContent}, {"bad\r", ErrContent}, {"bad\u202e", ErrContent}, {"\x1b[31m", ErrContent},
		{"ghp_" + strings.Repeat("x", 36), ErrContent},
		{"@ts-" + "ignore", ErrFindings}, {"verify = " + "False", ErrFindings},
		{strings.Repeat("z\n", maxLines+1), ErrSize}, {strings.Repeat("z", maxPreview), ErrSize}, {strings.Repeat("z", maxFile+1), ErrSize},
	} {
		write(t, draft, test.body)
		if p, err := Prepare(target, draft); err != test.want || p != nil {
			t.Errorf("size %d expected %v got %v", len(test.body), test.want, err)
		}
	}
	write(t, draft, newText)
	write(t, target, "secret\x00")
	if p, err := Prepare(target, draft); p != nil || err != ErrContent {
		t.Fatal("unsafe removed text exposed")
	}
}

func TestPreviewShowsExactLineEndings(t *testing.T) {
	setup(t)
	for _, test := range []struct {
		old, new, match string
		del, add        int
	}{
		{"", "后记\n", "+ 1 \"后记\\n\"", 0, 1},
		{"a\nb\n", "a\nb", "- 2 \"b\\n\"\n+ 2 \"b\"", 1, 1},
		{"a\r\nb\n", "a\nb\n", "- 1 \"a\\r\\n\"", 1, 1},
		{"a\nb\n", "", "- 2 \"b\\n\"", 2, 0},
		{"a\nb\n", "a\n\nb\n", "+ 2 \"\\n\"", 0, 1},
		{"a\nb\nc\n", "A\nb\nC\n", "+ 2 \"b\\n\"", 3, 3},
	} {
		write(t, target, test.old)
		write(t, draft, test.new)
		p := prepare(t)
		if s := p.Summary(); s.Removed != test.del || s.Added != test.add || !strings.Contains(p.Preview(), test.match) {
			t.Errorf("wrong span: %s", p.Preview())
		}
	}
}

func TestRecheckPinnedParentAndCleanUpStaging(t *testing.T) {
	setup(t)
	p := prepare(t)
	if err := os.Rename("docs", "saved"); err != nil {
		t.Fatal(err)
	}
	if p.replace() != ErrStale {
		t.Fatal("missing parent")
	}
	write(t, target, oldText)
	if p.replace() != ErrStale {
		t.Fatal("changed parent")
	}
	assertClean(t)
	assertText(t, target, oldText)
	assertText(t, "saved/intro.txt", oldText)
	p = prepare(t)
	write(t, draft, "different\n")
	if p.replace() != ErrStale {
		t.Fatal("copy changed during staging")
	}
	assertClean(t)
	assertText(t, target, oldText)
}

func TestMergedPolicyConflict(t *testing.T) {
	setup(t)
	write(t, policy.DefaultGlobalPolicyPath(), "mode: shadow\n")
	if _, err := Prepare(target, draft); err != ErrPolicy {
		t.Fatal("review active under a shadow baseline")
	}
}

func TestPreviewOutsideGitAtPolicyRoot(t *testing.T) {
	setup(t)
	if err := os.Remove(".git"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && localName("a\\file") {
		t.Fatal("ambiguous path")
	}
	prepare(t)
	t.Chdir("docs")
	write(t, "second.txt", "proposal")
	if _, err := Prepare("intro.txt", "second.txt"); err != ErrPath {
		t.Fatal("ignored ancestor policy")
	}
}
