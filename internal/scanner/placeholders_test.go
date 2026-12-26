package scanner

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPlaceholderAppliesOnlyToItsOwnValue(t *testing.T) {
	sample := "sk-" + strings.Repeat("X", 34)
	token := "sk-" + strings.Repeat("Zq2pV", 7)
	for _, tc := range []struct {
		line  string
		count int
	}{
		{"Example notes only", 0}, {"Use " + sample, 0}, {"Example notes and " + token, 1},
		{sample + " " + token, 1}, {token + " # see example.com", 1},
	} {
		got := ScanAgentFileSecrets("AGENTS.md", "Heading\n"+tc.line+"\n")
		if len(got) != tc.count {
			t.Errorf("expected %d findings, got %d", tc.count, len(got))
		}
		if len(got) > 0 {
			raw, _ := json.Marshal(got)
			if got[0].Line != 2 || strings.Contains(string(raw), token) {
				t.Error("incorrect or sensitive diagnostic")
			}
		}
	}
}
