package ast

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const maxNestedDepth = 6

// Command represents a single parsed shell command extracted from the AST.
type Command struct {
	Name         string
	RawName      string
	Args         []string
	Flags        map[string]bool
	EnvOverrides map[string]string
	Redirects    []Redirect
	Wrappers     []string
	Depth        int
	InPipeline   bool
	PipelineIdx  int
	Dynamic      bool
	ResolvedVar  bool
	Raw          string
	posArgs      []string
	posReady     bool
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
	Raw                  string
	Commands             []Command
	Pipelines            []Pipeline
	Redirects            []Redirect
	Assignments          map[string]string
	HasSubshell          bool
	HasCmdSubst          bool
	HasProcSubstDownload bool
	HasDynamicExec       bool
	NestedScripts        []string
	ParseErr             error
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

// Analyze parses a Bash/POSIX shell command string into a structured AST analysis,
// including static constant propagation for shell variable assignments (e.g. `a=rm; $a -rf /`).
func Analyze(input string) *Analysis {
	a := &Analysis{
		Raw:         input,
		Assignments: make(map[string]string),
	}
	if strings.TrimSpace(input) == "" {
		return a
	}
	analyzeRecursive(input, 0, a, a.Assignments)
	return a
}

func analyzeRecursive(script string, depth int, a *Analysis, env map[string]string) {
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

	// Pass 1: Collect simple static variable assignments (`a=rm`, `export CMD="rm -rf"`)
	// and record pipeline topologies & redirects by exact AST node pointer.
	type pipeSlot struct {
		pipeIdx int
		cmdIdx  int
	}
	pipelineMap := make(map[*syntax.CallExpr]pipeSlot)

	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Assign:
			if n.Name != nil && n.Value != nil {
				val, _, _ := wordToString(n.Value, env)
				if n.Append {
					env[n.Name.Value] += val
				} else {
					env[n.Name.Value] = val
				}
			}
		case *syntax.DeclClause:
			for _, assign := range n.Args {
				if assign.Name != nil && assign.Value != nil {
					val, _, _ := wordToString(assign.Value, env)
					env[assign.Name.Value] = val
				}
			}
		case *syntax.Subshell:
			a.HasSubshell = true
		case *syntax.CmdSubst:
			a.HasCmdSubst = true
		case *syntax.ProcSubst:
			if n.Op == syntax.CmdIn {
				syntax.Walk(n, func(inner syntax.Node) bool {
					if c, ok := inner.(*syntax.CallExpr); ok && len(c.Args) > 0 {
						lit, _, _ := wordToString(c.Args[0], env)
						base := strings.ToLower(normalizeCmdName(lit))
						if base == "curl" || base == "wget" {
							a.HasProcSubstDownload = true
							return false
						}
					}
					return true
				})
			}
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				// Skip nested pipe nodes already collected from their enclosing maximal pipeline root.
				if first := leftmostPipelineCall(n); first != nil {
					if _, seen := pipelineMap[first]; seen {
						return true
					}
				}
				calls := collectPipelineCalls(n)
				if len(calls) > 1 {
					pIdx := len(a.Pipelines)
					cmds := make([]Command, 0, len(calls))
					for _, c := range calls {
						if _, seen := pipelineMap[c]; !seen {
							pipelineMap[c] = pipeSlot{pipeIdx: pIdx, cmdIdx: len(cmds)}
							cmds = append(cmds, extractCommand(c, depth, true, pIdx, env))
						}
					}
					if len(cmds) > 0 {
						a.Pipelines = append(a.Pipelines, Pipeline{Commands: cmds})
					}
				}
			}
		case *syntax.Stmt:
			if len(n.Redirs) > 0 {
				a.Redirects = append(a.Redirects, extractRedirs(n.Redirs, env)...)
			}
		}
		return true
	})

	// Pass 2: Extract commands with constant propagation & recursive nested script parsing.
	syntax.Walk(file, func(node syntax.Node) bool {
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok {
			return true
		}

		if len(call.Args) == 0 {
			for _, assign := range call.Assigns {
				if assign.Name != nil && assign.Value != nil {
					val, _, _ := wordToString(assign.Value, env)
					env[assign.Name.Value] = val
				}
			}
			return true
		}

		slot, inPipe := pipelineMap[call]
		cmd := extractCommand(call, depth, inPipe, slot.pipeIdx, env)
		if cmd.Dynamic && isIndirectOrSlicedParamWord(call.Args[0]) {
			a.HasDynamicExec = true
		}
		cmd.Redirects = extractRedirs(stmt.Redirs, env)
		a.Commands = append(a.Commands, cmd)

		if inPipe && slot.pipeIdx < len(a.Pipelines) && slot.cmdIdx < len(a.Pipelines[slot.pipeIdx].Commands) {
			a.Pipelines[slot.pipeIdx].Commands[slot.cmdIdx].Redirects = cmd.Redirects
		}

		nested := extractNestedScripts(cmd)
		for _, sub := range nested {
			a.NestedScripts = append(a.NestedScripts, sub)
			analyzeRecursive(sub, depth+1, a, env)
		}
		if cmd.Name == "eval" || (shellInterpreters[cmd.Name] && cmd.Flags["c"] && len(nested) == 0) {
			a.HasDynamicExec = true
		}
		return true
	})
}

func leftmostPipelineCall(b *syntax.BinaryCmd) *syntax.CallExpr {
	cur := b
	for cur != nil && cur.X != nil && cur.X.Cmd != nil {
		switch c := cur.X.Cmd.(type) {
		case *syntax.CallExpr:
			return c
		case *syntax.BinaryCmd:
			if c.Op == syntax.Pipe || c.Op == syntax.PipeAll {
				cur = c
				continue
			}
			return nil
		default:
			return nil
		}
	}
	return nil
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

func extractCommand(call *syntax.CallExpr, depth int, inPipe bool, pipeIdx int, env map[string]string) Command {
	var words []string
	dynamic := false
	resolvedVar := false

	for _, w := range call.Args {
		lit, isDyn, didResolve := wordToString(w, env)
		if isDyn {
			dynamic = true
		}
		if didResolve {
			resolvedVar = true
			// If an unquoted variable or $IFS expanded into multiple whitespace-separated tokens
			// (e.g. `CMD="rm -rf"; $CMD /` or `rm${IFS}-rf${IFS}/`), split tokens safely for flag/arg parsing.
			if (isUnquotedParamWord(w) || hasUnquotedIFS(w)) && strings.ContainsAny(lit, " \t") {
				words = append(words, strings.Fields(lit)...)
				continue
			}
		}
		words = append(words, lit)
	}

	cmd := Command{
		Flags:        make(map[string]bool),
		EnvOverrides: make(map[string]string),
		Depth:        depth,
		InPipeline:   inPipe,
		PipelineIdx:  pipeIdx,
		Dynamic:      dynamic,
		ResolvedVar:  resolvedVar,
		Raw:          formatNode(call),
	}
	for _, assign := range call.Assigns {
		if assign.Name != nil && assign.Value != nil {
			val, _, _ := wordToString(assign.Value, env)
			cmd.EnvOverrides[assign.Name.Value] = val
		}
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
				if k, v, ok := strings.Cut(tok, "="); ok && k != "" {
					cmd.EnvOverrides[k] = v
				}
				idx++
				continue
			}
			if strings.HasPrefix(tok, "-") && tok != "-" && tok != "--" {
				if base == "env" && (tok == "-S" || tok == "--split-string" || strings.HasPrefix(tok, "--split-string=")) {
					var splitStr string
					if strings.HasPrefix(tok, "--split-string=") {
						splitStr = strings.TrimPrefix(tok, "--split-string=")
						idx++
					} else if idx+1 < len(words) {
						splitStr = words[idx+1]
						idx += 2
					} else {
						idx++
					}
					if fields := strings.Fields(splitStr); len(fields) > 0 {
						rest := append([]string{}, fields...)
						rest = append(rest, words[idx:]...)
						words = append(words[:idx], rest...)
					}
					continue
				}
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
		cmd.posArgs = computePositionalArgs(cmd.Args)
		cmd.posReady = true
		return cmd
	}

	cmd.RawName = words[idx]
	cmd.Name = normalizeCmdName(words[idx])
	cmd.Args = words[idx+1:]
	parseFlags(cmd.Args, cmd.Flags)
	cmd.posArgs = computePositionalArgs(cmd.Args)
	cmd.posReady = true
	if len(words) > 0 && isIndirectOrSlicedParamWord(call.Args[0]) {
		cmd.Dynamic = true
	}
	return cmd
}

func isIndirectOrSlicedParamWord(w *syntax.Word) bool {
	for _, p := range w.Parts {
		if pe, ok := p.(*syntax.ParamExp); ok {
			if pe.Excl || pe.Slice != nil {
				return true
			}
		}
	}
	return false
}

func isUnquotedParamWord(w *syntax.Word) bool {
	if len(w.Parts) != 1 {
		return false
	}
	_, ok := w.Parts[0].(*syntax.ParamExp)
	return ok
}

func hasUnquotedIFS(w *syntax.Word) bool {
	for _, p := range w.Parts {
		if pe, ok := p.(*syntax.ParamExp); ok && pe.Param != nil && pe.Param.Value == "IFS" {
			return true
		}
	}
	return false
}

func unescapeBareShellLit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			b.WriteByte(s[i])
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func unescapeDblQuotedLit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '"' || next == '\\' || next == '$' || next == '`' {
				i++
				b.WriteByte(next)
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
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
			if len(a) > 2 {
				flags[a[1:]] = true
			}
			for _, ch := range a[1:] {
				flags[string(ch)] = true
			}
		}
	}
}

func extractRedirs(redirs []*syntax.Redirect, env map[string]string) []Redirect {
	var out []Redirect
	for _, r := range redirs {
		target := ""
		if r.Word != nil {
			target, _, _ = wordToString(r.Word, env)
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

func wordToString(w *syntax.Word, env map[string]string) (string, bool, bool) {
	var b strings.Builder
	dynamic := false
	resolved := false

	resolveParam := func(name string) {
		if val, ok := env[name]; ok {
			b.WriteString(val)
			resolved = true
			return
		}
		if name == "IFS" {
			b.WriteString(" ")
			resolved = true
			return
		}
		dynamic = true
		b.WriteString("$" + name)
	}

	for _, p := range w.Parts {
		switch part := p.(type) {
		case *syntax.Lit:
			b.WriteString(unescapeBareShellLit(part.Value))
		case *syntax.SglQuoted:
			if part.Dollar {
				b.WriteString(decodeANSICString(part.Value))
				resolved = true
			} else {
				b.WriteString(part.Value)
			}
		case *syntax.DblQuoted:
			for _, dp := range part.Parts {
				switch inner := dp.(type) {
				case *syntax.Lit:
					b.WriteString(unescapeDblQuotedLit(inner.Value))
				case *syntax.ParamExp:
					resolveParam(inner.Param.Value)
				case *syntax.CmdSubst:
					dynamic = true
					b.WriteString("$(...)")
				default:
					dynamic = true
					b.WriteString(formatNode(inner))
				}
			}
		case *syntax.ParamExp:
			if part.Excl || part.Slice != nil {
				dynamic = true
			}
			resolveParam(part.Param.Value)
		case *syntax.ProcSubst:
			dynamic = true
			b.WriteString(formatNode(part))
		case *syntax.CmdSubst:
			dynamic = true
			b.WriteString("$(...)")
		default:
			dynamic = true
			b.WriteString(formatNode(part))
		}
	}
	return b.String(), dynamic, resolved
}

func formatNode(n syntax.Node) string {
	var b strings.Builder
	_ = syntax.NewPrinter().Print(&b, n)
	return strings.TrimSpace(b.String())
}

// decodeANSICString decodes Bash ANSI-C $'...' escape sequences (\xHH, \uHHHH, \UHHHHHHHH, \NNN, \n, \t, etc.)
// so obfuscated commands like `$'\x72\x6d' -rf /` are resolved cleanly to `rm -rf /`.
func decodeANSICString(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'e', 'E':
			b.WriteByte(0x1b)
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case '\\', '\'', '"', '?':
			b.WriteByte(s[i])
		case 'x':
			end := i + 1
			for end < len(s) && end < i+3 && isHexDigit(s[end]) {
				end++
			}
			if end > i+1 {
				if v, err := strconv.ParseUint(s[i+1:end], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i = end - 1
					continue
				}
			}
			b.WriteString(`\x`)
		case 'u', 'U':
			maxDigits := 4
			if s[i] == 'U' {
				maxDigits = 8
			}
			end := i + 1
			for end < len(s) && end < i+1+maxDigits && isHexDigit(s[end]) {
				end++
			}
			if end > i+1 {
				if v, err := strconv.ParseUint(s[i+1:end], 16, 32); err == nil {
					b.WriteRune(rune(v))
					i = end - 1
					continue
				}
			}
			b.WriteByte('\\')
			b.WriteByte(s[i])
		case '0', '1', '2', '3', '4', '5', '6', '7':
			end := i
			for end < len(s) && end < i+3 && s[end] >= '0' && s[end] <= '7' {
				end++
			}
			if v, err := strconv.ParseUint(s[i:end], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i = end - 1
				continue
			}
			b.WriteByte(s[i])
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// PositionalArgs returns cached non-flag arguments after stripping flag tokens.
func (c Command) PositionalArgs() []string {
	if c.posReady {
		return c.posArgs
	}
	return computePositionalArgs(c.Args)
}

func computePositionalArgs(args []string) []string {
	var out []string
	afterDoubleDash := false
	for _, a := range args {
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
