package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/secretbroker"
)

func TestUsageErrorsAndUnavailableInputs(t *testing.T) {
	fixture(t)
	for _, line := range []string{"", "help", "--help", "--version", "version", "-v", "policy list"} {
		out, _ := callCLI(t, 0, "", strings.Fields(line)...)
		if !strings.Contains(out, "fencectl") {
			t.Fatalf("no usage for %s", line)
		}
	}
	for _, line := range []string{"scan", "check", "exec", "sandbox", "secret set", "secret list", "secret rm", "mcp-proxy", "diff-gate", "redact", "eval", "policy validate", "policy test", "policy replay", "audit", "attest", "watch", "unlock", "verify", "install pi", "uninstall pi", "doctor", "init", "lock", "supply-chain"} {
		t.Run(line, func(t *testing.T) {
			_, diag := callCLI(t, 2, "", append(strings.Fields(line), "--unrecognized-option")...)
			if !strings.Contains(diag, "unrecognized-option") {
				t.Fatalf("wrong diagnostic %s", diag)
			}
		})
	}
	for _, line := range []string{
		"bad-command", "install", "uninstall", "install pi unused", "uninstall pi unused", "doctor bad", "init extra",
		"policy", "policy unknown", "policy test nonexistent.yaml", "policy test --profile absent", "policy replay --profile absent",
		"check", "check --profile absent echo", "scan --config absent", "scan --json --sarif", "scan one two",
		"exec", "exec --role unknown echo", "exec --secret demo -- echo", "exec --sandbox --no-net --allow-host localhost -- echo",
		"sandbox", "sandbox --role unknown", "sandbox --secret-broker --secret missing -- echo",
		"exec --sandbox --secret-broker -- echo", "mcp-proxy", "mcp-proxy --role unknown -- echo", "mcp-proxy --no-net -- echo",
		"mcp-proxy --upstream http://localhost/ -- echo", "hook", "__landlock-exec",
		"secret", "secret unknown", "secret set", "secret set --value-stdin --value demo name", "secret rm",
		"lock --verify", "lock --sarif", "lock missing", "diff-gate --staged", "diff-gate --json --sarif",
		"supply-chain", "supply-chain other demo", "supply-chain --min-age-days 0 npm demo",
		"watch --once --config missing", "doctor --deep --config missing", "audit --config missing", "verify --config missing", "attest --config missing",
	} {
		t.Run(line, func(t *testing.T) { callCLI(t, 2, "", strings.Fields(line)...) })
	}
	for _, line := range []string{
		"install unknown", "uninstall unknown", "policy validate --config missing", "lock --lock .",
		"secret set sample --host localhost", "secret rm missing", "mcp-proxy -- fencectl-fixture-no-server",
	} {
		t.Run(line, func(t *testing.T) { callCLI(t, 1, "", strings.Fields(line)...) })
	}
}

func TestPolicySuiteAndAuditRecovery(t *testing.T) {
	fixture(t)
	callCLI(t, 0, "", "policy", "validate")
	good := "tests:\n  - name: baseline\n    command: git status\n    expect: allow\n"
	writeFixture(t, "good.yaml", good)
	writeFixture(t, "bad.yaml", strings.ReplaceAll(good, "allow", "deny"))
	out, _ := callCLI(t, 0, "", "policy", "test", "--json", "good.yaml")
	if !json.Valid([]byte(out)) || !strings.Contains(out, `"passed": 1`) {
		t.Fatal(out)
	}
	out, _ = callCLI(t, 1, "", "policy", "test", "--file", "bad.yaml")
	if !strings.Contains(out, "[FAIL]") || !strings.Contains(out, "baseline") {
		t.Fatal(out)
	}
	out, _ = callCLI(t, 0, "", "audit")
	if !strings.Contains(out, "EMPTY") {
		t.Fatal(out)
	}
	t.Setenv("FENCECTL_AUDIT_COMMANDS", "redacted")
	callCLI(t, 0, "git status\n", "check", "--audit")
	writeFixture(t, "candidate.yaml", "default_action: deny\n")
	out, _ = callCLI(t, 0, "", "policy", "replay", "--config", "candidate.yaml", "--audit", audit.DefaultPath())
	if !strings.Contains(out, "newly_blocked=1") || strings.Contains(out, "git status") {
		t.Fatal(out)
	}
	callCLI(t, 0, "", "verify")
	callCLI(t, 0, "", "attest", "--key-dir", "keys", "--out", "statement.json")
	out, _ = callCLI(t, 0, "", "attest", "--verify", "statement.json")
	if !strings.Contains(out, "unpinned") {
		t.Fatal(out)
	}
	out, _ = callCLI(t, 0, "", "attest", "--verify", "statement.json", "--pubkey", filepath.Join("keys", "signing.pub"))
	if !strings.Contains(out, "pinned to") {
		t.Fatal(out)
	}
	callCLI(t, 1, "", "attest", "--verify", "statement.json", "--pubkey", "absent")
	callCLI(t, 2, "", "attest", "--verify", "absent")
	callCLI(t, 1, "", "attest", "--out", ".")
	callCLI(t, 1, "", "attest", "--key-dir", "statement.json")
	writeFixture(t, "statement.json", "{")
	callCLI(t, 2, "", "attest", "--verify", "statement.json")
	writeFixture(t, "statement.json", "{}")
	callCLI(t, 1, "", "attest", "--verify", "statement.json")
	writeFixture(t, audit.DefaultPath(), "{bad\n")
	for _, cmd := range [][]string{{"verify"}, {"audit"}, {"attest"}, {"policy", "replay"}, {"watch", "--once"}} {
		callCLI(t, 1, "", cmd...)
	}
}

func TestSafeReportsAndLocalVault(t *testing.T) {
	fixture(t)
	secret := "sk-" + strings.Repeat("Zq2pV", 7)
	for _, opts := range [][]string{{}, {"--json"}} {
		out, _ := callCLI(t, 0, "public "+secret, append([]string{"redact"}, opts...)...)
		if !strings.Contains(out, "public") || strings.Contains(out, secret) {
			t.Fatal("incorrect redaction")
		}
		if len(opts) > 0 && !json.Valid([]byte(out)) {
			t.Fatal("invalid report")
		}
	}
	writeFixture(t, "CLAUDE.md", "api_key="+secret+"\n")
	out, diag := callCLI(t, 10, "", "scan", ".")
	if strings.Contains(out+diag, secret) || !strings.Contains(out, "CLAUDE.md") {
		t.Fatal("scan must identify location and keep sample private")
	}
	callCLI(t, 0, "", "secret", "set", "--host", "example.invalid", "--value", secret, "test-key")
	session, err := loadBrokerSession(true, "", []string{"test-key"})
	if err != nil || session == nil {
		t.Fatal(err)
	}
	out, _ = callCLI(t, 0, "", "secret", "list")
	if !strings.Contains(out, "TEST_KEY") || strings.Contains(out, secret) {
		t.Fatal("invalid metadata")
	}
	writeFixture(t, secretbroker.Open("").Path(), "corrupt")
	callCLI(t, 1, "", "secret", "list")
	callCLI(t, 1, "", "secret", "rm", "test-key")
	if _, err := loadBrokerSession(true, "", nil); err == nil {
		t.Fatal("damaged vault accepted")
	}
	if err := os.Remove("CLAUDE.md"); err != nil {
		t.Fatal(err)
	}
}

func TestPublicCorpusAndOfflinePackageChecks(t *testing.T) {
	fixture(t)
	out, _ := callCLI(t, 0, "", "eval")
	if !strings.Contains(out, "CATEGORY") {
		t.Fatal("missing per-category totals")
	}
	out, _ = callCLI(t, 0, "", "eval", "--json")
	var rep struct {
		Total int `json:"total_cases"`
		A     int `json:"attack_cases"`
		B     int `json:"benign_cases"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.A == 0 || rep.B == 0 || rep.A+rep.B != rep.Total {
		t.Fatalf("totals %+v %v", rep, err)
	}
	callCLI(t, 0, "", "supply-chain", "npm", "react")
	callCLI(t, 10, "", "supply-chain", "npm", "lodahs")
	callCLI(t, 11, "", "supply-chain", "pypi", "https://packages.example.invalid/pkg.whl")
}
