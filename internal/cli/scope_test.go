package cli

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pineandpeat/fencectl/internal/state"
)

func TestUnlockRequiresOneUnambiguousScope(t *testing.T) {
	fixture(t)
	const seed = `{"version":1,"sessions":{"one":{"session_id":"one","locked":true},"two":{"session_id":"two","locked":true}}}`
	for _, args := range [][]string{
		{}, {" "}, {"--session", ""}, {"--session", " "}, {"one", "two"}, {"--all", "one"}, {"--session", "one", "two"}, {"--session", "one", "--all"}, {"--session=", "--all"}, {"--all=false"}, {"--session", "one", "--session", "two"},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			if err := os.WriteFile("sessions.json", []byte(seed), 0600); err != nil {
				t.Fatal(err)
			}
			callCLI(t, 2, "", append([]string{"unlock", "--state", "sessions.json"}, args...)...)
			b, err := os.ReadFile("sessions.json")
			if err != nil || string(b) != seed {
				t.Fatalf("unsafe unlock changed stored state, %v", err)
			}
		})
	}
	if err := os.WriteFile("sessions.json", []byte(seed), 0600); err != nil {
		t.Fatal(err)
	}
	callCLI(t, 0, "", "unlock", "--state", "sessions.json", "--session", " one ")
	if alerts, err := state.Open("sessions.json").ActiveAlerts(time.Now()); err != nil || len(alerts) != 2 {
		t.Fatal("session lookup shortened a distinct ID", alerts, err)
	}
	for _, args := range [][]string{{"--session", "one"}, {"one"}} {
		if err := os.WriteFile("sessions.json", []byte(seed), 0600); err != nil {
			t.Fatal(err)
		}
		callCLI(t, 0, "", append([]string{"unlock", "--state", "sessions.json"}, args...)...)
		store := state.Open("sessions.json")
		alerts, err := store.ActiveAlerts(time.Now())
		if err != nil || len(alerts) != 1 || alerts[0].SessionID != "two" {
			t.Fatalf("unexpected remaining alerts %v %v", alerts, err)
		}
		callCLI(t, 0, "", "unlock", "--state", "sessions.json", "--all")
		if a, err := store.ActiveAlerts(time.Now()); err != nil || len(a) != 0 {
			t.Fatalf("explicit all %v %v", a, err)
		}
		out, _ := callCLI(t, 0, "", "unlock", "--state", "sessions.json", "--all")
		if !strings.Contains(out, "No locked") {
			t.Fatal(out)
		}
	}
	callCLI(t, 1, "", "unlock", "--state", ".", "--all")
}

func TestMCPStatusUsesEffectiveRoleWithoutDisclosingUpstream(t *testing.T) {
	fixture(t)
	for _, role := range []string{"readonly", "reviewer", "coder"} {
		for _, url := range []string{"http://test:fixtureMARKER@127.0.0.1/fixtureMARKER?key=fixtureMARKER", "http://127.0.0.1/%XXfixtureMARKER"} {
			out, diag := callCLI(t, 1, "", "mcp-proxy", "--role", role, "--upstream", url, "--listen", "invalid-address")
			if strings.Contains(out+diag, "fixtureMARKER") {
				t.Error("upstream details disclosed by status or error")
			}
			expect := "read_only=true"
			if role == "coder" {
				expect = "read_only=false"
			}
			if !strings.Contains(diag, expect) {
				t.Errorf("missing effective setting %s for %s", expect, role)
			}
			if strings.Contains(diag, "listening on") {
				t.Error("reported a successful bind before opening listener")
			}
		}
	}
}
func TestSecretRemovalRejectsUnconsumedArguments(t *testing.T) {
	fixture(t)
	callCLI(t, 0, "fixture\n", "secret", "set", "sample", "--host", "localhost", "--value-stdin")
	callCLI(t, 2, "", "secret", "rm", "sample", "other")
	callCLI(t, 2, "", "secret", "rm", "sample", "--vault-dir", "unused")
	callCLI(t, 2, "", "secret", "list", "unused")
	out, _ := callCLI(t, 0, "", "secret", "list")
	if !strings.Contains(out, "sample") || strings.Contains(out, "fixture") {
		t.Error("unexpected vault metadata")
	}
}
