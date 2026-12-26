package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func TestVerifyOnlyNewProbeMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger")
	l := OpenForReplay(path)
	zero, err := l.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	next := func(tag string) {
		t.Helper()
		if _, err := l.WithProbe(tag).Append("hook:pi:write", policy.Decision{Action: policy.ActionAllow, Command: "synthetic command"}, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	next("earlier")
	for range 24 {
		next("")
	}
	before, err := l.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := l.ProbeEntriesSince(before); err != nil || len(got) != 0 {
		t.Fatal("returned past event", err)
	}
	next("fresh")
	next("")
	if got, err := l.ProbeEntriesSince(before); err != nil || len(got) != 1 || got[0].Probe != "fresh" || got[0].Seq != 26 || got[0].Command != "" {
		t.Fatal("wrong suffix", err)
	}
	if got, err := l.ProbeEntriesSince(zero); err != nil || len(got) != 2 {
		t.Fatal("empty prefix", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, broken := range []string{string(raw) + "bad\n", strings.Replace(string(raw), "fresh", "changed", 1), ""} {
		if err := os.WriteFile(path, []byte(broken), 0600); err != nil {
			t.Fatal(err)
		}
		if p, err := l.ProbeEntriesSince(before); err == nil || len(p) != 0 {
			t.Fatal("exposed unverified metadata")
		}
		if broken != "" {
			if _, err := l.Checkpoint(); err == nil {
				t.Error("corrupt history created a checkpoint")
			}
		}
	}
}
