package ast

import (
	"slices"
	"strings"
	"testing"
)

// These are parser inputs only. All command names denote harmless examples.
func TestAssignmentOrderAndScope(t *testing.T) {
	for _, tc := range []struct {
		script string
		names  string
		value  string
	}{
		{"item=pri; item+=ntf; $item hello", "printf", "printf"},
		{"item=echo; item=printf true; $item done", "true echo", "echo"},
		{"item=echo; (item=printf; $item hi); $item end", "printf echo", "echo"},
		{"item=echo; sh -c 'item=printf; $item hi'; $item end", "sh printf echo", "echo"},
		{"item=echo; export item=printf; $item end", "printf", "printf"},
		{"item=echo; $item start | cat; item=printf; $item end", "echo cat printf", "printf"},
	} {
		a := Analyze(tc.script)
		var names []string
		for _, cmd := range a.Commands {
			names = append(names, cmd.Name)
		}
		if a.ParseErr != nil || strings.Join(names, " ") != tc.names || a.Assignments["item"] != tc.value {
			t.Errorf("%q got %v env=%v err=%v", tc.script, names, a.Assignments, a.ParseErr)
		}
		if len(a.Pipelines) > 0 && a.Pipelines[0].Commands[0].Name != names[0] {
			t.Error("pipeline differs from direct command")
		}
	}
	first := Analyze("$item early; item=echo")
	if len(first.Commands) != 1 || first.Commands[0].ResolvedVar || !first.Commands[0].Dynamic {
		t.Error("used a later assignment")
	}
}

func TestParseOrdinaryWrapperOptionsAndPositionals(t *testing.T) {
	for _, line := range []string{"timeout --signal TERM --kill-after 1 --verbose 3 printf -- -data", "env --split-string='printf --' -data", "env -i -- printf -- -data", "nice -n 1 printf -- -data"} {
		a := Analyze(line)
		if a.ParseErr != nil || len(a.Commands) != 1 {
			t.Fatal(line)
		}
		c := a.Commands[0]
		if c.Name != "printf" || !slices.Equal(c.PositionalArgs(), []string{"-data"}) || len(c.Flags) != 0 || len(c.Wrappers) == 0 {
			t.Errorf("unexpected command %+v", c)
		}
	}
	for _, line := range []string{"env -S", "timeout", "env --", "nice -n"} {
		a := Analyze(line)
		if len(a.Commands) != 1 || a.Commands[0].Name != strings.Fields(line)[0] {
			t.Fatalf("incomplete wrapper %s", line)
		}
	}
	c := Command{Args: []string{"--quiet", "-", "--", "-file", "--"}}
	if !slices.Equal(c.PositionalArgs(), []string{"-", "-file", "--"}) {
		t.Fatal("bad positionals")
	}
	if a := Analyze("''"); len(a.Commands) != 1 || a.Commands[0].Name != "" {
		t.Fatal("invalid name normalization")
	}
}

func TestExpansionMetadataAndDepth(t *testing.T) {
	a := Analyze(`(echo "$(printf hello)" "$((1 + 2))" $((2 + 3)))`)
	if a.ParseErr != nil || !a.HasSubshell || !a.HasCmdSubst || len(a.Commands) < 2 || !a.Commands[0].Dynamic {
		t.Fatalf("missing metadata %+v", a)
	}
	for _, src := range []string{"eval 'printf hello'", "sh -c", "${name:0:1} greeting", "${!name} text"} {
		if a := Analyze(src); a.ParseErr != nil || !a.HasDynamicExec {
			t.Errorf("missing dynamic metadata %s", src)
		}
	}
	if a := Analyze(strings.Repeat("eval ", maxNestedDepth+2) + "echo hi"); !a.HasDynamicExec || len(a.Commands) != maxNestedDepth+1 {
		t.Errorf("unexpected recursion bound %d", len(a.Commands))
	}
}

func TestANSIStrings(t *testing.T) {
	for raw, want := range map[string]string{
		"plain": "plain", `\a\b\e\E\f\n\r\t\v`: "\a\b\x1b\x1b\f\n\r\t\v",
		`\\\'\"\?`: "\\'\"?", `\101\x42\u4f60\U0001F30D`: "AB你🌍",
		`\x\u\U\z`: `\x\u\U\z`, `\777`: "777",
	} {
		if s := decodeANSICString(raw); s != want {
			t.Errorf("%q => %q want %q", raw, s, want)
		}
	}
}
