package agents

import (
	"slices"
	"testing"
)

// Keep the public list aligned with the actual doctor output. Only six have installable integrations. Discovery does not imply enforcement.
func TestSupportedClientCatalog(t *testing.T) {
	want := []string{"antigravity", "claude", "codex", "copilot", "cursor", "gemini", "grok-aider", "opencode", "pi", "t3-code"}
	var ids, hooks []string
	for _, s := range catalog {
		ids = append(ids, s.id)
		if s.project != "" {
			hooks = append(hooks, s.id)
		}
	}
	slices.Sort(ids)
	slices.Sort(hooks)
	if !slices.Equal(ids, want) || !slices.Equal(hooks, []string{"antigravity", "claude", "codex", "cursor", "gemini", "pi"}) {
		t.Fatalf("unexpected clients %q with installable hooks %q", ids, hooks)
	}
}
