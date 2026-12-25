package hook

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/policy"
)

func FuzzHookFailClosedOnMalformedJSON(f *testing.F) {
	f.Add(`{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`)
	f.Add(`{"tool_name":"WebFetch","tool_input":{"url":"http://169.254.169.254/latest/meta-data/"}}`)
	f.Add(`{broken json`)
	f.Add(``)
	f.Add(`null`)
	f.Add(`[]`)
	f.Add("\x00\xff\xfe")

	eng, err := policy.NewEngine(policy.DefaultConfig())
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, payload string) {
		if len(payload) > 32768 {
			return
		}
		var rawCheck map[string]any
		validObject := json.Unmarshal([]byte(payload), &rawCheck) == nil && rawCheck != nil

		for _, dialect := range []string{"claude", "codex", "pi", "generic"} {
			var out, errBuf bytes.Buffer
			code := Handle(dialect, strings.NewReader(payload), &out, &errBuf, eng, nil)

			// Invariant: malformed non-JSON payload MUST fail-closed (never allow!).
			if !validObject && json.Unmarshal([]byte(payload), new(GenericEvent)) != nil {
				switch dialect {
				case "claude":
					if !strings.Contains(out.String(), `"deny"`) {
						t.Fatalf("claude failed open on malformed JSON %q: out=%q", payload, out.String())
					}
				case "pi":
					if !strings.Contains(out.String(), `"block":true`) {
						t.Fatalf("pi failed open on malformed JSON %q: out=%q", payload, out.String())
					}
				default:
					if code != 2 {
						t.Fatalf("%s failed open (exit=%d) on malformed JSON %q", dialect, code, payload)
					}
				}
			}
		}
	})
}
