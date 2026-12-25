package audit

import (
	"path/filepath"
	"testing"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestEd25519AttestationSignVerifyAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	ledger := Open(filepath.Join(dir, "audit.jsonl"))

	_, err := ledger.Append("cli:check", policy.Decision{Action: policy.ActionAllow, Command: "git status"}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ledger.Append("hook:claude:Bash", policy.Decision{Action: policy.ActionDeny, Command: "rm -rf /"}, 2, nil)
	if err != nil {
		t.Fatal(err)
	}

	_, priv, err := LoadOrGenerateSigningKey(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}

	att, err := CreateAttestation(ledger, priv, "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	if att.Payload.EntriesCount != 2 || att.Payload.Denied != 1 || att.Payload.Allowed != 1 {
		t.Fatalf("unexpected payload counts: %+v", att.Payload)
	}
	if err := VerifyAttestation(att); err != nil {
		t.Fatalf("expected valid Ed25519 attestation, got: %v", err)
	}

	// Tamper with a single counter -> signature verification must fail
	att.Payload.Denied = 0
	if err := VerifyAttestation(att); err == nil {
		t.Fatal("expected VerifyAttestation to fail on tampered payload")
	}
}
