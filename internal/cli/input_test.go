package cli

import (
	"os"
	"strings"
	"testing"
)

// A successful check must always correspond to the requested input. In
// particular an extra path must never silently select the default config.
func TestRejectUnusedInputsBeforeReadingOrChangingState(t *testing.T) {
	fixture(t)
	writeFixture(t, "good.yaml", "tests:\n  - name: status\n    command: git status\n    expect: allow\n")
	for _, line := range []string{
		"policy validate missing.yaml", "policy list extra", "policy test good.yaml missing.yaml", "policy test --file good.yaml another.yml",
		"policy replay missing.jsonl", "audit extra", "watch --once extra", "verify wrong.jsonl", "redact ignored.txt",
		"eval extra", "attest extra", "attest --pubkey missing.pub", "attest --verify missing.json --out output.json",
		"attest --verify missing.json --key-dir unused", "attest --verify missing.json --config unused",
	} {
		t.Run(line, func(t *testing.T) {
			callCLI(t, 2, "", strings.Fields(line)...)
			if _, err := os.Stat("output.json"); !os.IsNotExist(err) {
				t.Fatal("created unintended output")
			}
		})
	}
}
