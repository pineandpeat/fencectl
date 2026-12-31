package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestDoctorShowsEffectivePolicyWithoutClaimingDelivery(t *testing.T) {
	fixture(t)
	const target = "review"
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	const marker = "DOCTOR_PRIVATE_TEST"
	for _, client := range []string{"claude", "pi", "codex", "cursor"} {
		args := []string{"install", client, "--dir", target}
		if client == "pi" {
			args = append(args, "--shadow")
		}
		callCLI(t, 0, "", args...)
	}
	callCLI(t, 0, "", "install", "codex", "--global")
	writeFixture(t, policy.DefaultGlobalPolicyPath(), "role: readonly\nprofile: strict\nprotected_paths: ["+marker+"]\n")
	writeFixture(t, filepath.Join(target, ".fencectl.yaml"), "role: coder\n")
	out, diag := callCLI(t, 0, "", "doctor", "--dir", target)
	if !strings.Contains(out, "role=readonly") || !strings.Contains(out, "profile=strict") ||
		!strings.Contains(out, "fencectl doctor --live claude --readonly") || strings.Contains(out+diag, marker) {
		t.Fatalf("effective policy or suggestion missing: %s %s", out, diag)
	}
	out, diag = callCLI(t, 0, "", "doctor", "--dir", target, "--json")
	var rows []struct {
		ID                  string
		Verified, Protected bool
		Policy              struct{ Role, Profile, Mode string }
		Check               string `json:"live_check"`
	}
	if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) == 0 || strings.Contains(out+diag, marker) {
		t.Fatalf("bad inventory: %v", err)
	}
	for _, row := range rows {
		if row.Verified || row.Protected {
			t.Errorf("protection claimed for %s", row.ID)
		}
		if row.ID == "claude" {
			if row.Policy.Role != "readonly" || row.Policy.Profile != "strict" || row.Policy.Mode != "enforce" || row.Check != "fencectl doctor --live claude --readonly" {
				t.Errorf("unexpected %v", row)
			}
		} else if row.Check != "" {
			t.Errorf("unexpected live check for %s", row.ID)
		}
	}
	if dirs, err := filepath.Glob(filepath.Join(target, "fencectl-probe-*")); err != nil || len(dirs) != 0 {
		t.Fatal(dirs, err)
	}
	if _, err := os.Lstat(audit.DefaultPath()); !os.IsNotExist(err) {
		t.Fatal("static inventory wrote an audit event")
	}
}

func TestDoctorOnlySuggestsFeasibleChecks(t *testing.T) {
	fixture(t)
	callCLI(t, 0, "", "install", "codex", "--global")
	for _, tc := range []struct {
		name, policy, hint, role string
		status                   int
	}{
		{"default", "profile: balanced\n", "fencectl doctor --live codex", "default", 0},
		{"readonly", "role: readonly\n", "fencectl doctor --live codex --readonly", "readonly", 0},
		{"observe", "mode: shadow\nrole: readonly\n", "", "readonly", 0},
		{"restricted-read", "role: readonly\ndefault_action: deny\n", "", "readonly", 0},
		{"reviewer", "role: reviewer\n", "", "reviewer", 0},
		{"invalid", "role: bad_setting\n", "", "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFixture(t, policy.DefaultGlobalPolicyPath(), tc.policy)
			out, diag := callCLI(t, tc.status, "", "doctor", "--json")
			var rows []doctorRow
			if err := json.Unmarshal([]byte(out), &rows); err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				if row.ID != "codex" {
					continue
				}
				if row.LiveCheck != tc.hint || (tc.status == 0 && (row.Policy == nil || row.Policy.Role != tc.role)) ||
					(tc.status != 0 && (row.Policy != nil || !strings.Contains(diag, "unavailable"))) {
					t.Fatalf("inventory %s, diagnostic %s", out, diag)
				}
				return
			}
			t.Fatal("missing client")
		})
	}
	callCLI(t, 2, "", "doctor", "--config", "example.yaml")
}

func TestDoctorExplainsUnavailableLiveChecks(t *testing.T) {
	fixture(t)
	probe := func(want string) {
		t.Helper()
		out, _ := callCLI(t, 0, "", "doctor", "--json")
		var rows []struct {
			ID      string
			Blocked string `json:"live_unavailable"`
			Command string `json:"live_check"`
		}
		if err := json.Unmarshal([]byte(out), &rows); err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.ID == "claude" && (!strings.Contains(row.Blocked, want) || row.Command != "") {
				t.Fatalf("want %s, got %+v", want, row)
			}
		}
		out, _ = callCLI(t, 0, "", "doctor")
		if !strings.Contains(out, want) {
			t.Fatalf("missing reason %q in text inventory", want)
		}
		_, diag := callCLI(t, 2, "", "doctor", "--live", "claude", "--readonly")
		if !strings.Contains(diag, want) {
			t.Fatalf("missing reason %q in %s", want, diag)
		}
	}
	writeFixture(t, ".fencectl.yaml", "role: readonly\n")
	callCLI(t, 0, "", "install", "claude", "--shadow")
	probe("shadow hook")
	callCLI(t, 0, "", "install", "claude", "--global")
	probe("both project and global")
	callCLI(t, 0, "", "uninstall", "claude")
	writeFixture(t, ".fencectl.yaml", "role: readonly\ndefault_action: deny\n")
	probe("test read")
	writeFixture(t, policy.DefaultGlobalPolicyPath(), "role: readonly\nmode: shadow\n")
	probe("shadow policy")
}

func TestDoctorBoundsReviewAndLiveEvidence(t *testing.T) {
	fixture(t)
	for _, client := range []string{"claude", "codex", "pi", "cursor"} {
		callCLI(t, 0, "", "install", client)
	}
	writeFixture(t, policy.DefaultGlobalPolicyPath(), "role: readonly\n")
	writeFixture(t, ".fencectl.yaml", "review_edits: true\n")
	out, _ := callCLI(t, 0, "", "doctor", "--json")
	var rows []struct {
		ID                  string
		Verified, Protected bool
		Policy              struct {
			Blocked string `json:"review_unavailable"`
		}
		Tools struct{ Control, Restricted string } `json:"live_tools"`
	}
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{"claude": {"Read", "Write"}, "codex": {"Bash", "apply_patch"}, "pi": {"read", "write"}}
	for _, row := range rows {
		pair, ok := want[row.ID]
		if row.Verified || row.Protected || pair != [2]string{row.Tools.Control, row.Tools.Restricted} || (ok && row.Policy.Blocked == "") {
			t.Errorf("unexpected static claim or scope for %s", row.ID)
		}
	}
	out, _ = callCLI(t, 0, "", "doctor")
	if !strings.Contains(out, "Operator replacement unavailable") || !strings.Contains(out, "Bash then apply_patch") {
		t.Fatal("missing base-policy or probe scope detail")
	}
	writeFixture(t, policy.DefaultGlobalPolicyPath(), "profile: strict\n")
	out, _ = callCLI(t, 0, "", "doctor", "--json")
	if strings.Contains(out, "review_unavailable") {
		t.Fatal("strict profile alone need not block ordinary files")
	}
	writeFixture(t, ".fencectl.yaml", "role: coder\n")
	out, _ = callCLI(t, 0, "", "doctor")
	if !strings.Contains(out, "apply_patch then apply_patch") {
		t.Fatal("two-write probe described as a read")
	}
}
