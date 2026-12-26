package audit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func putLedgerData(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestBoundedUnicodeLabelsSurviveRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events")
	l := OpenForReplay(path)
	d := policy.Decision{Command: strings.Repeat("审", 3000), Action: policy.ActionAllow}
	for i := 0; i < maxAuditFindings+5; i++ {
		d.Findings = append(d.Findings, policy.Finding{RuleID: strings.Repeat("例", 46), File: "not-retained", Line: i + 1})
	}
	e, err := l.Append("hook:pi:custom:private", d, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !utf8.ValidString(e.Command) || !utf8.ValidString(e.Findings[0].RuleID) || !strings.HasSuffix(e.Command, "...(truncated)") || len(e.Findings) != maxAuditFindings || e.Source != "hook:pi:other" {
		t.Errorf("incorrect truncation or label")
	}
	if n, err := l.Verify(); err != nil || n != 1 {
		t.Errorf("round trip: %d %v", n, err)
	}
	if _, err := l.Append("cli", policy.Decision{Action: policy.ActionAllow}, 0, nil); err != nil {
		t.Error(err)
	}
}

func TestRecoverCompleteLinesOnly(t *testing.T) {
	for _, initial := range []string{"", "\r\n\n", strings.Repeat("\n", tailReadWindowSize+1)} {
		path := filepath.Join(t.TempDir(), "events")
		putLedgerData(t, path, []byte(initial))
		l := Open(path)
		d := policy.Decision{Action: policy.ActionAllow}
		head, err := l.Append("cli", d, 0, nil)
		if err != nil || head.Seq != 1 {
			t.Fatal(head, err)
		}
		head.Command = strings.Repeat("a", tailReadWindowSize+64)
		head.Hash, err = computeHash(head)
		if err != nil {
			t.Fatal(err)
		}
		line, err := json.Marshal(head)
		if err != nil {
			t.Fatal(err)
		}
		putLedgerData(t, path, line)
		next, err := l.Append("cli", d, 0, nil)
		if err != nil || next.Seq != 2 || next.PrevHash != head.Hash {
			t.Fatal(next, err)
		}
		if n, err := l.Verify(); n != 2 || err != nil {
			t.Fatal(n, err)
		}
	}
}

func TestRefuseCorruptOrUnwritableLedger(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events")
	for _, bad := range []string{"{", `{"seq":1}`, strings.Repeat("x", tailReadWindowSize+8), strings.Repeat("x", 5<<20)} {
		putLedgerData(t, path, []byte(bad))
		l := Open(path)
		if _, err := l.Append("cli", policy.Decision{}, 0, nil); err == nil {
			t.Fatal("accepted broken tail")
		}
		if raw, err := os.ReadFile(path); err != nil || string(raw) != bad {
			t.Fatal("changed broken file")
		}
		if _, err := l.Verify(); err == nil {
			t.Fatal("verified broken file")
		}
	}
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked+".lock", 0700); err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{locked, filepath.Join(path, "events"), locked + ".lock"} {
		if _, err := Open(other).Append("cli", policy.Decision{}, 0, nil); err == nil {
			t.Error("accepted unavailable file")
		}
	}
}

func TestOfflineAttestationRejectsMissingEvidenceAndUnexpectedKeys(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "signing.key")
	pubPath := filepath.Join(dir, "signing.pub")
	for _, data := range []string{"@@", "YWJj"} {
		putLedgerData(t, privPath, []byte(data))
		if _, _, err := LoadOrGenerateSigningKey(dir); err == nil {
			t.Error("accepted invalid private key")
		}
		if _, err := LoadPublicKey(privPath); err == nil {
			t.Error("accepted invalid public key")
		}
	}
	seed := bytes.Repeat([]byte{8}, ed25519.SeedSize)
	putLedgerData(t, privPath, []byte(base64.StdEncoding.EncodeToString(seed)))
	pub, priv, err := LoadOrGenerateSigningKey(dir)
	if err != nil || !bytes.Equal(priv.Seed(), seed) {
		t.Fatal(err)
	}
	if _, err := CreateAttestation(nil, priv, "test"); err == nil {
		t.Fatal("missing ledger")
	}
	path := filepath.Join(dir, "events")
	ledger := Open(path)
	if _, err := CreateAttestation(ledger, nil, "test"); err == nil {
		t.Fatal("missing key")
	}
	if _, err := ledger.Append("cli", policy.Decision{Action: policy.ActionAllow}, 0, nil); err != nil {
		t.Fatal(err)
	}
	att, err := CreateAttestation(ledger, priv, "test")
	if err != nil || VerifyAttestationWithKey(att, pub) != nil {
		t.Fatal(err)
	}
	if VerifyAttestation(nil) == nil || VerifyAttestationWithKey(att, []byte{1}) == nil {
		t.Error("missing input or bad trust pin")
	}
	for _, mutate := range []func(*Attestation){
		func(v *Attestation) { v.Algorithm = "unknown" },
		func(v *Attestation) { v.PublicKey = "@@@" },
		func(v *Attestation) { v.Signature = "abc" },
		func(v *Attestation) {
			v.Payload.ChainValid = false
			msg, err := json.Marshal(v.Payload)
			if err != nil {
				t.Fatal(err)
			}
			v.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
		},
	} {
		copy := *att
		mutate(&copy)
		if VerifyAttestation(&copy) == nil {
			t.Fatal("accepted invalid envelope")
		}
	}
	putLedgerData(t, path, []byte(`{"seq":1,"action":"allow"}`))
	if _, err := CreateAttestation(ledger, priv, "test"); err == nil {
		t.Error("signed corrupt history")
	}
	if err := os.Remove(privPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(pubPath, 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrGenerateSigningKey(dir); err == nil {
		t.Error("ignored inaccessible public file")
	}
}
