package ast

import (
	"fmt"
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const maxNestedDepth = 4

// Command represents a single parsed shell command extracted from the AST.
type Command struct {
	Name        string
	RawName     string
	Args        []string
	Flags       map[string]bool
	Redirects   []Redirect
	Wrappers    []string
	Depth       int
	InPipeline  bool
	PipelineIdx int
	Dynamic     bool
	Raw         string
}

// Redirect represents an I/O redirection attached to a command or statement.
type Redirect struct {
	Op     string
	Target string
	Write  bool
	Read   bool
}

// Pipeline groups commands connected via pipes (| or |&).
type Pipeline struct {
	Commands []Command
}

// Analysis holds the structured AST extraction of a shell command string.
type Analysis struct {
	Raw            string
	Commands       []Command
	Pipelines      []Pipeline
	Redirects      []Redirect
	HasSubshell    bool
	HasCmdSubst    bool
	HasDynamicExec bool
	NestedScripts  []string
	ParseErr       error
}

var transparentWrappers = map[string]bool{
	"sudo":    true,
	"command": true,
	"builtin": true,
	"nohup":   true,
	"time":    true,
	"nice":    true,
	"env":     true,
}

var shellInterpreters = map[string]bool{
	"sh":   true,
	"bash": true,
	"zsh":  true,
	"dash": true,
	"ash":  true,
	"ksh":  true,
}

// Analyze parses a Bash/POSIX shell command string into a structured AST analysis.
func Analyze(input string) *Analysis {
	a := &Analysis{Raw: input}
	if strings.TrimSpace(input) == "" {
		return a
	}
	analyzeRecursive(input, 0, a)
	return a
}

func analyzeRecursive(script string, depth int, a *Analysis) {
	if depth > maxNestedDepth {
		a.HasDynamicExec = true
		return
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(script), "")
	if err != nil {
		if a.ParseErr == nil {
			a.ParseErr = fmt.Errorf("shell parse error at depth %d: %w", depth, err)
		}
		return
	}

	pipelineMap := make(map[*syntax.CallExpr]int)

	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Subshell:
			a.HasSubshell = true
		case *syntax.CmdSubst:
			a.HasCmdSubst = true
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				calls := collectPipelineCalls(n)
				if len(calls) > 1 {
					pIdx := len(a.Pipelines)
					var cmds []Command
					for _, c := range calls {
						if _, seen := pipelineMap[c]; !seen {
							pipelineMap[c] = pIdx
							cmds = append(cmds, extractCommand(c, depth, true, pIdx))
						}
					}
					if len(cmds) > 0 {
						a.Pipelines = append(a.Pipelines, Pipeline{Commands: cmds})
					}
				}
			}
		case *syntax.Stmt:
			if len(n.Redirs) > 0 {
				a.Redirects = append(a.Redirects, extractRedirs(n.Redirs)...)
			}
		}
		return true
	})

	syntax.Walk(file, func(node syntax.Node) bool {
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok {
			return true
		}

		pIdx, inPipe := pipelineMap[call]
		cmd := extractCommand(call, depth, inPipe, pIdx)
		cmd.Redirects = extractRedirs(stmt.Redirs)
		a.Commands = append(a.Commands, cmd)

		if inPipe && pIdx < len(a.Pipelines) {
			for i := range a.Pipelines[pIdx].Commands {
				if a.Pipelines[pIdx].Commands[i].Raw == cmd.Raw && len(a.Pipelines[pIdx].Commands[i].Redirects) == 0 {
					a.Pipelines[pIdx].Commands[i].Redirects = cmd.Redirects
				}
			}
		}

		nested := extractNestedScripts(cmd)
		for _, sub := range nested {
			a.NestedScripts = append(a.NestedScripts, sub)
			analyzeRecursive(sub, depth+1, a)
		}
		if cmd.Name == "eval" || (shellInterpreters[cmd.Name] && cmd.Flags["c"] && len(nested) == 0) {
			a.HasDynamicExec = true
		}
		return true
	})
}

func collectPipelineCalls(b *syntax.BinaryCmd) []*syntax.CallExpr {
	var out []*syntax.CallExpr
	collectSide := func(s *syntax.Stmt) {
		if s == nil || s.Cmd == nil {
			return
		}
		switch c := s.Cmd.(type) {
		case *syntax.BinaryCmd:
			if c.Op == syntax.Pipe || c.Op == syntax.PipeAll {
				out = append(out, collectPipelineCalls(c)...)
			}
		case *syntax.CallExpr:
			out = append(out, c)
		}
	}
	collectSide(b.X)
	collectSide(b.Y)
	return out
}

func extractCommand(call *syntax.CallExpr, depth int, inPipe bool, pipeIdx int) Command {
	var words []string
	dynamic := false
	for _, w := range call.Args {
		lit, isDyn := wordToString(w)
		if isDyn {
			dynamic = true
		}
		words = append(words, lit)
	}

	cmd := Command{
		Flags:       make(map[string]bool),
		Depth:       depth,
		InPipeline:  inPipe,
		PipelineIdx: pipeIdx,
		Dynamic:     dynamic,
		Raw:         formatNode(call),
	}
	if len(words) == 0 {
		return cmd
	}

	idx := 0
	for idx < len(words) {
		base := normalizeCmdName(words[idx])
		if !transparentWrappers[base] {
			break
		}
		cmd.Wrappers = append(cmd.Wrappers, base)
		idx++
		for idx < len(words) {
			tok := words[idx]
			if base == "env" && strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") {
				idx++
				continue
			}
			if strings.HasPrefix(tok, "-") && tok != "-" && tok != "--" {
				if (base == "sudo" && (tok == "-u" || tok == "-g" || tok == "-C" || tok == "-h")) ||
					(base == "nice" && tok == "-n") ||
					(base == "env" && (tok == "-u" || tok == "-C")) {
					idx += 2
					continue
				}
				idx++
				continue
			}
			if tok == "--" {
				idx++
			}
			break
		}
	}

	if idx < len(words) && normalizeCmdName(words[idx]) == "timeout" {
		cmd.Wrappers = append(cmd.Wrappers, "timeout")
		idx++
		for idx < len(words) && strings.HasPrefix(words[idx], "-") {
			tok := words[idx]
			if tok == "-s" || tok == "-k" || tok == "--signal" || tok == "--kill-after" {
				idx += 2
				continue
			}
			idx++
		}
		if idx < len(words) {
			idx++
		}
	}

	if idx >= len(words) {
		cmd.RawName = words[0]
		cmd.Name = normalizeCmdName(words[0])
		cmd.Args = words[1:]
		parseFlags(cmd.Args, cmd.Flags)
		return cmd
	}

	cmd.RawName = words[idx]
	cmd.Name = normalizeCmdName(words[idx])
	cmd.Args = words[idx+1:]
	parseFlags(cmd.Args, cmd.Flags)
	return cmd
}

func normalizeCmdName(raw string) string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return ""
	}
	return filepath.Base(cleaned)
}

func parseFlags(args []string, flags map[string]bool) {
	for _, a := range args {
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "--") && len(a) > 2 {
			name := a[2:]
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				name = name[:eq]
			}
			flags[name] = true
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			// Preserve single-dash multi-letter flags like -delete / -exec for `find`
			if len(a) > 2 {
				flags[a[1:]] = true
			}
			for _, ch := range a[1:] {
				flags[string(ch)] = true
			}
		}
	}
}

func extractRedirs(redirs []*syntax.Redirect) []Redirect {
	var out []Redirect
	for _, r := range redirs {
		target := ""
		if r.Word != nil {
			target, _ = wordToString(r.Word)
		}
		isWrite := r.Op == syntax.RdrOut || r.Op == syntax.AppOut || r.Op == syntax.RdrAll || r.Op == syntax.AppAll || r.Op == syntax.ClbOut || r.Op == syntax.RdrInOut
		isRead := r.Op == syntax.RdrIn || r.Op == syntax.RdrInOut || r.Op == syntax.WordHdoc
		out = append(out, Redirect{
			Op:     r.Op.String(),
			Target: target,
			Write:  isWrite,
			Read:   isRead,
		})
	}
	return out
}

func extractNestedScripts(cmd Command) []string {
	var scripts []string
	if shellInterpreters[cmd.Name] {
		for i := 0; i < len(cmd.Args); i++ {
			a := cmd.Args[i]
			if a == "-c" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "c")) {
				if i+1 < len(cmd.Args) && strings.TrimSpace(cmd.Args[i+1]) != "" {
					scripts = append(scripts, cmd.Args[i+1])
				}
				break
			}
		}
	}
	if cmd.Name == "eval" && len(cmd.Args) > 0 {
		joined := strings.Join(cmd.Args, " ")
		if strings.TrimSpace(joined) != "" {
			scripts = append(scripts, joined)
		}
	}
	return scripts
}

func wordToString(w *syntax.Word) (string, bool) {
	var b strings.Builder
	dynamic := false
	for _, p := range w.Parts {
		switch part := p.(type) {
		case *syntax.Lit:
			b.WriteString(part.Value)
		case *syntax.SglQuoted:
			b.WriteString(part.Value)
		case *syntax.DblQuoted:
			for _, dp := range part.Parts {
				switch inner := dp.(type) {
				case *syntax.Lit:
					b.WriteString(inner.Value)
				case *syntax.ParamExp:
					dynamic = true
					b.WriteString("$" + inner.Param.Value)
				case *syntax.CmdSubst:
					dynamic = true
					b.WriteString("$(...)")
				default:
					dynamic = true
					b.WriteString(formatNode(inner))
				}
			}
		case *syntax.ParamExp:
			dynamic = true
			b.WriteString("$" + part.Param.Value)
		case *syntax.CmdSubst:
			dynamic = true
			b.WriteString("$(...)")
		default:
			dynamic = true
			b.WriteString(formatNode(part))
		}
	}
	return b.String(), dynamic
}

func formatNode(n syntax.Node) string {
	var b strings.Builder
	_ = syntax.NewPrinter().Print(&b, n)
	return strings.TrimSpace(b.String())
}

// PositionalArgs returns non-flag arguments after stripping flag tokens.
func (c Command) PositionalArgs() []string {
	var out []string
	afterDoubleDash := false
	for _, a := range c.Args {
		if !afterDoubleDash && a == "--" {
			afterDoubleDash = true
			continue
		}
		if !afterDoubleDash && strings.HasPrefix(a, "-") && a != "-" {
			continue
		}
		out = append(out, a)
	}
	return out
}
