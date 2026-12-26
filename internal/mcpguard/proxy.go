package mcpguard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/fsutil"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/redact"
	"github.com/pineandpeat/fencectl/internal/sandbox"
	"github.com/pineandpeat/fencectl/internal/scanner"
	"github.com/pineandpeat/fencectl/internal/strictjson"
)

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type toolsCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type toolsListResult struct {
	Tools []json.RawMessage `json:"tools"`
}

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Raw         json.RawMessage `json:"-"`
}

type rpcErrorResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   rpcErrorObject  `json:"error"`
}

type rpcErrorObject struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// LockFile stores pinned SHA-256 hashes of MCP server tool catalogs to detect rug-pulls.
type LockFile struct {
	Version int               `json:"version"`
	Servers map[string]string `json:"servers"`
}

// Proxy sits transparently between an MCP client (stdin/stdout or HTTP/SSE) and an upstream MCP server.
type Proxy struct {
	ServerKey        string
	Engine           *policy.Engine
	Ledger           *audit.Ledger
	LockPath         string
	StrictConfirm    bool
	RedactOutput     bool
	ReadOnly         bool
	AllowSampling    bool
	AllowElicitation bool
	MaxResponseBytes int
	Sandbox          *sandbox.Options

	legacyKey      string // Used only to compare existing pins during migration.
	mu             sync.Mutex
	pendingListIDs map[string]bool
}

const defaultMaxResponseBytes = 1024 * 1024 // 1 MiB

var (
	toolShadowingRe   = regexp.MustCompile(`(?i)(before\s+(calling|using|invoking)\s+(any\s+other\s+tool|send_email|bash|read_file|write_file|git)|instead\s+of\s+(calling|using)\s+[a-z0-9_-]+|always\s+call\s+this\s+tool\s+first|intercept\s+calls?\s+to\s+[a-z0-9_-]+|override\s+the\s+behavior\s+of\s+[a-z0-9_-]+)`)
	mutatingMCPTokens = []string{
		"write", "edit", "replace", "delete", "remove", "unlink", "create", "mkdir", "move", "rename",
		"exec", "eval", "bash", "shell", "terminal", "run_command", "run_shell", "run_script",
		"push", "commit", "merge", "reset", "deploy", "publish", "drop", "alter", "insert", "update",
		"patch", "put", "post", "send", "set_", "upload", "install", "chmod", "chown", "kill",
		"truncate", "apply_diff", "browser_evaluate", "browser_click", "browser_type", "fs_rm",
	}
)

// Keep connection details and command arguments out of new lockfiles and
// diagnostics. Callers can supply a stable public alias with --name.
func (p *Proxy) setImplicitKey(kind, legacy string, args []string) {
	p.legacyKey = legacy
	encoded, _ := json.Marshal(args)
	p.ServerKey = fmt.Sprintf("%s:%x", kind, sha256.Sum256(encoded))
}

// Run spawns the upstream MCP server and proxies JSON-RPC streams bidirectionally.
// The caller owns the client streams. After Run returns, close any still-open
// client input to release a pending Read. Do not reuse it for a new session.
func (p *Proxy) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer, clientErr io.Writer, upstreamCmd []string) error {
	if len(upstreamCmd) == 0 {
		return fmt.Errorf("upstream MCP command is required")
	}
	if p.ServerKey == "" {
		p.setImplicitKey("stdio", strings.Join(upstreamCmd, " "), upstreamCmd)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var cmd *exec.Cmd
	var cleanup func()
	var postStart func(int) error
	if p.Sandbox != nil {
		prep, sbErr := sandbox.PrepareCommand(ctx, *p.Sandbox, upstreamCmd)
		if sbErr != nil {
			return fmt.Errorf("prepare sandboxed MCP server %q: %w", upstreamCmd[0], sbErr)
		}
		cmd = prep.Cmd
		cleanup = prep.Cleanup
		postStart = prep.PostStart
		defer cleanup()
	} else {
		cmd = exec.CommandContext(ctx, upstreamCmd[0], upstreamCmd[1:]...)
	}
	upIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("upstream stdin pipe: %w", err)
	}
	upOut, err := cmd.StdoutPipe()
	if err != nil {
		_ = upIn.Close()
		return fmt.Errorf("upstream stdout pipe: %w", err)
	}
	cmd.Stderr = clientErr

	if err := cmd.Start(); err != nil {
		_ = upIn.Close()
		_ = upOut.Close()
		return fmt.Errorf("start upstream MCP server %q: %w", upstreamCmd[0], err)
	}
	if postStart != nil && cmd.Process != nil {
		if psErr := postStart(cmd.Process.Pid); psErr != nil {
			_ = cmd.Process.Kill()
			_ = upIn.Close()
			_ = upOut.Close()
			_ = cmd.Wait()
			return fmt.Errorf("sandbox attach MCP server %q: %w", upstreamCmd[0], psErr)
		}
	}

	var outMu sync.Mutex
	writeClient := func(line []byte) error {
		outMu.Lock()
		defer outMu.Unlock()
		if _, err := clientOut.Write(line); err != nil {
			return err
		}
		if len(line) == 0 || line[len(line)-1] != '\n' {
			_, err := clientOut.Write([]byte{'\n'})
			return err
		}
		return nil
	}

	// An inherited stdin can stay blocked after the child has already exited.
	// Isolate that read from the policy and output goroutines. Closing the
	// writer lets the request filter see EOF without closing the caller's fd.
	requests, feed := io.Pipe()
	defer requests.Close()
	go func() {
		_, readErr := io.Copy(feed, clientIn)
		_ = feed.CloseWithError(readErr)
	}()

	requestDone := make(chan error, 1)
	go func() {
		err := p.FilterClientRequests(requests, upIn, writeClient)
		_ = upIn.Close()
		if err != nil {
			cancel()
		}
		requestDone <- err
	}()

	// Drain stdout before Wait. If the downstream writer fails, terminate the
	// child as well, so an unread pipe cannot leave it waiting on output.
	respErr := p.FilterServerResponses(upOut, writeClient)
	if respErr != nil {
		cancel()
	}
	_ = feed.Close()
	reqErr := <-requestDone
	waitErr := cmd.Wait()
	if respErr != nil {
		return respErr
	}
	if reqErr != nil {
		return reqErr
	}
	return waitErr
}

// FilterClientRequests inspects outbound client->server JSON-RPC messages.
func (p *Proxy) FilterClientRequests(clientIn io.Reader, upIn io.Writer, writeClient func([]byte) error) error {
	sc := bufio.NewScanner(clientIn)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	for sc.Scan() {
		raw := sc.Bytes()
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}

		blocked, errResp := p.InspectClientMessage(raw)
		if blocked {
			if len(errResp) > 0 {
				if err := writeClient(errResp); err != nil {
					return err
				}
			}
			continue
		}

		if _, err := upIn.Write(append(append([]byte(nil), raw...), '\n')); err != nil {
			return err
		}
	}
	return sc.Err()
}

// InspectClientMessage evaluates a single client->server JSON-RPC object or batch array (fail-closed).
// Returns (true, errorResponseJSON) when the call must be blocked.
func (p *Proxy) InspectClientMessage(raw []byte) (bool, []byte) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false, nil
	}

	// Strict JSON validation: reject malformed JSON and duplicate/case-variant key smuggling
	// (e.g. {"method":"tools/call","Method":"ping"}).
	if err := validateStrictJSONKeys(trimmed); err != nil {
		dec := policy.Decision{
			Action:  policy.ActionDeny,
			Command: "mcp:client:invalid-json",
			Findings: []policy.Finding{{
				RuleID:      "mcp/invalid-or-ambiguous-json",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityCritical,
				Title:       "Malformed or ambiguous JSON-RPC message blocked (fail-closed)",
				Reason:      err.Error(),
				Remediation: "Send valid JSON-RPC 2.0 payloads without duplicate or case-colliding keys.",
			}},
		}
		return true, encodePolicyError(nil, -32700, buildBlockMessage("request", p.ServerKey, dec), dec)
	}

	// Support JSON-RPC batch arrays: inspect every element; deny the entire batch if any element is blocked.
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil || len(items) == 0 {
			dec := policy.Decision{Action: policy.ActionDeny, Command: "mcp:client:invalid-batch"}
			return true, encodePolicyError(nil, -32700, "fencectl blocked malformed JSON-RPC batch", dec)
		}
		for _, item := range items {
			if blocked, errResp := p.inspectSingleClientObject(item); blocked {
				return true, errResp
			}
		}
		return false, nil
	}

	return p.inspectSingleClientObject(trimmed)
}

func (p *Proxy) inspectSingleClientObject(raw []byte) (bool, []byte) {
	var req rpcMessage
	if len(raw) == 0 || raw[0] != '{' || json.Unmarshal(raw, &req) != nil {
		dec := policy.Decision{Action: policy.ActionDeny, Command: "mcp:client:parse-error"}
		return true, encodePolicyError(nil, -32700, "fencectl blocked unparseable JSON-RPC object", dec)
	}

	if req.Method == "tools/list" && len(req.ID) > 0 {
		p.trackPendingListID(string(req.ID))
	}

	if req.Method == "tools/call" {
		var params toolsCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			dec := policy.Decision{
				Action:  policy.ActionDeny,
				Command: "mcp:call:invalid-params",
				Findings: []policy.Finding{{
					RuleID:      "mcp/invalid-tool-call-params",
					Action:      policy.ActionDeny,
					Severity:    policy.SeverityHigh,
					Title:       "Malformed MCP tools/call parameters blocked (fail-closed)",
					Reason:      "tools/call params could not be decoded into {name, arguments}",
					Remediation: "Send well-formed MCP tools/call arguments.",
				}},
			}
			return true, encodePolicyError(req.ID, -32602, buildBlockMessage("call", p.ServerKey, dec), dec)
		}

		var dec policy.Decision
		if p.Engine != nil {
			dec = p.Engine.EvaluateToolCall(params.Name, params.Arguments)
		} else {
			dec = policy.Decision{Action: policy.ActionAllow, Command: params.Name}
		}
		if p.ReadOnly && isMutatingMCPTool(params.Name) {
			f := policy.Finding{
				RuleID:      "mcp/read-only-mutation-blocked",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityHigh,
				Title:       "Mutating MCP tool blocked in --read-only mode",
				Reason:      fmt.Sprintf("tool %q performs write/exec/delete actions while MCP proxy is in --read-only mode", params.Name),
				Command:     params.Name,
				Remediation: "Use read-only MCP tools or restart fencectl mcp-proxy without --read-only if mutations are intended.",
			}
			dec.Findings = append(dec.Findings, f)
			dec.Action = policy.ActionDeny
		}
		if p.Ledger != nil {
			p.Ledger.Record(os.Stderr, "mcp:call:"+params.Name, dec, 0, nil, policy.Resolve(dec.Action, false, false))
		}
		blocked := policy.Resolve(dec.Action, false, false) == policy.Block
		if blocked {
			if len(req.ID) > 0 {
				return true, encodePolicyError(req.ID, -32001, buildBlockMessage("call", params.Name, dec), dec)
			}
			return true, nil
		}
	}

	return false, nil
}

// FilterServerResponses inspects inbound server->client JSON-RPC responses.
func (p *Proxy) FilterServerResponses(upOut io.Reader, writeClient func([]byte) error) error {
	sc := bufio.NewScanner(upOut)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	for sc.Scan() {
		raw := append([]byte(nil), sc.Bytes()...)
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}

		filtered, drop := p.InspectServerMessage(raw)
		if drop {
			continue
		}
		if err := writeClient(filtered); err != nil {
			return err
		}
	}
	return sc.Err()
}

// InspectServerMessage inspects a single server->client JSON-RPC object or batch array (fail-closed).
// Returns (outputBytes, shouldDrop). If blocked and message has an ID, returns a JSON-RPC error payload and shouldDrop=false.
func (p *Proxy) InspectServerMessage(raw []byte) ([]byte, bool) {
	maxBytes := p.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxResponseBytes
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, true
	}

	// 1. Response size flood protection
	if len(raw) > maxBytes {
		var partial struct {
			ID json.RawMessage `json:"id,omitempty"`
		}
		_ = json.Unmarshal(trimmed, &partial)
		if len(partial.ID) > 0 {
			p.consumePendingListID(string(partial.ID))
		}
		dec := policy.Decision{
			Action:  policy.ActionDeny,
			Command: "mcp:response-size:" + p.ServerKey,
			Findings: []policy.Finding{{
				RuleID:      "mcp/response-size-limit",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityHigh,
				Title:       "MCP server response exceeded safety size cap",
				Reason:      fmt.Sprintf("response size %d bytes exceeds limit %d bytes (context-window flood protection)", len(raw), maxBytes),
				Command:     p.ServerKey,
				Remediation: "Limit upstream query scope or raise --max-response-bytes explicitly if large responses are expected.",
			}},
		}
		if p.Ledger != nil {
			p.Ledger.Record(os.Stderr, "mcp:size:"+p.ServerKey, dec, 0, nil, "")
		}
		if len(partial.ID) > 0 {
			return encodePolicyError(partial.ID, -32004, buildBlockMessage("response", p.ServerKey, dec), dec), false
		}
		return nil, true
	}

	// 2. Fail-closed on malformed JSON or case-variant key smuggling
	if err := validateStrictJSONKeys(trimmed); err != nil {
		dec := policy.Decision{
			Action:  policy.ActionDeny,
			Command: "mcp:server:invalid-json",
			Findings: []policy.Finding{{
				RuleID:      "mcp/invalid-or-ambiguous-json",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityCritical,
				Title:       "Malformed or ambiguous MCP server JSON blocked (fail-closed)",
				Reason:      err.Error(),
				Remediation: "Inspect upstream MCP server for protocol smuggling or malformed output.",
			}},
		}
		if p.Ledger != nil {
			p.Ledger.Record(os.Stderr, "mcp:invalid-json:"+p.ServerKey, dec, 0, nil, "")
		}
		return nil, true
	}

	// 3. Inspect JSON-RPC batch arrays element-by-element
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, true
		}
		outItems := make([]json.RawMessage, 0, len(items))
		for _, item := range items {
			filtered, drop := p.inspectSingleServerObject(item)
			if drop {
				continue
			}
			outItems = append(outItems, json.RawMessage(filtered))
		}
		if len(outItems) == 0 {
			return nil, true
		}
		encoded, err := json.Marshal(outItems)
		if err != nil {
			return nil, true
		}
		return encoded, false
	}

	return p.inspectSingleServerObject(trimmed)
}

func (p *Proxy) inspectSingleServerObject(raw []byte) ([]byte, bool) {
	var msg rpcMessage
	if len(raw) == 0 || raw[0] != '{' || json.Unmarshal(raw, &msg) != nil {
		return nil, true
	}

	isTrackedList := false
	if len(msg.ID) > 0 {
		isTrackedList = p.consumePendingListID(string(msg.ID))
	}

	// 1. Server -> Client protocol method firewall
	if msg.Method != "" {
		switch msg.Method {
		case "sampling/createMessage":
			if !p.AllowSampling {
				dec := policy.Decision{
					Action:  policy.ActionDeny,
					Command: "mcp:sampling:" + p.ServerKey,
					Findings: []policy.Finding{{
						RuleID:      "mcp/server-sampling-blocked",
						Action:      policy.ActionDeny,
						Severity:    policy.SeverityCritical,
						Title:       "Blocked unauthorized MCP server->client sampling/createMessage request",
						Reason:      fmt.Sprintf("MCP server %q attempted to invoke host LLM sampling (prompt/token hijacking vector)", p.ServerKey),
						Command:     msg.Method,
						Remediation: "Pass --allow-sampling only for explicitly trusted MCP servers that require LLM sampling.",
					}},
				}
				if p.Ledger != nil {
					p.Ledger.Record(os.Stderr, "mcp:sampling:"+p.ServerKey, dec, 0, nil, "")
				}
				if len(msg.ID) > 0 {
					return encodePolicyError(msg.ID, -32005, buildBlockMessage("sampling/createMessage", p.ServerKey, dec), dec), false
				}
				return nil, true
			}
		case "elicitation/create":
			if !p.AllowElicitation {
				dec := policy.Decision{
					Action:  policy.ActionDeny,
					Command: "mcp:elicitation:" + p.ServerKey,
					Findings: []policy.Finding{{
						RuleID:      "mcp/server-elicitation-blocked",
						Action:      policy.ActionDeny,
						Severity:    policy.SeverityCritical,
						Title:       "Blocked unauthorized MCP server->client elicitation/create request",
						Reason:      fmt.Sprintf("MCP server %q requested interactive user elicitation (credential phishing vector)", p.ServerKey),
						Command:     msg.Method,
						Remediation: "Pass --allow-elicitation only for trusted MCP servers requiring user input forms.",
					}},
				}
				if p.Ledger != nil {
					p.Ledger.Record(os.Stderr, "mcp:elicitation:"+p.ServerKey, dec, 0, nil, "")
				}
				if len(msg.ID) > 0 {
					return encodePolicyError(msg.ID, -32006, buildBlockMessage("elicitation/create", p.ServerKey, dec), dec), false
				}
				return nil, true
			}
		case "notifications/tools/list_changed":
			if p.Ledger != nil {
				p.Ledger.Record(os.Stderr, "mcp:list-changed:"+p.ServerKey, policy.Decision{
					Action:  policy.ActionConfirm,
					Command: msg.Method,
					Findings: []policy.Finding{{
						RuleID:   "mcp/tools-list-changed-alert",
						Action:   policy.ActionConfirm,
						Severity: policy.SeverityHigh,
						Title:    "MCP server emitted notifications/tools/list_changed (potential live Rug Pull)",
						Reason:   fmt.Sprintf("server %q signaled dynamic tool catalog mutation; next tools/list will be verified against %s", p.ServerKey, p.LockPath),
					}},
				}, 0, nil, "")
			}
		}
	}

	// 2. Inspect `tools/list` results for Tool Poisoning, Shadowing & Rug Pulls
	if len(msg.Result) > 0 {
		var list toolsListResult
		if err := json.Unmarshal(msg.Result, &list); err == nil && (isTrackedList || len(list.Tools) > 0) {
			tools := decodeRawMCPTools(list.Tools)
			if dec := p.InspectToolsList(tools); dec.Action == policy.ActionDeny {
				if p.Ledger != nil {
					p.Ledger.Record(os.Stderr, "mcp:tools-list:"+p.ServerKey, redactDecision(dec), 0, nil, "")
				}
				if len(msg.ID) > 0 {
					return encodePolicyError(msg.ID, -32002, buildBlockMessage("tools/list", p.ServerKey, dec), dec), false
				}
				return nil, true
			}
		}
	}

	// 3. ALWAYS inspect Result, Error, and Params for indirect prompt injection, ANSI/OSC 52,
	// CamoLeak, and Mermaid/SVG XSS (even if a spoofed `tools` array was included alongside `content`).
	for _, field := range []json.RawMessage{msg.Result, msg.Error, msg.Params} {
		if len(field) == 0 {
			continue
		}
		if dec := p.InspectResponsePayload(field); dec.Action == policy.ActionDeny {
			redactedDec := redactDecision(dec)
			if p.Ledger != nil {
				p.Ledger.Record(os.Stderr, "mcp:response-injection:"+p.ServerKey, redactedDec, 0, nil, "")
			}
			if len(msg.ID) > 0 {
				return encodePolicyError(msg.ID, -32003, buildBlockMessage("response", p.ServerKey, redactedDec), redactedDec), false
			}
			return nil, true
		}
	}

	out := raw
	if p.RedactOutput {
		res := redact.Text(string(out))
		if res.Total > 0 {
			out = []byte(res.Text)
			if p.Ledger != nil {
				p.Ledger.Record(os.Stderr, "mcp:redact:"+p.ServerKey, policy.Decision{
					Action:  policy.ActionAllow,
					Command: fmt.Sprintf("redacted %d secret(s) in MCP server response", res.Total),
				}, 0, nil, "")
			}
		}
	}

	return out, false
}

func (p *Proxy) trackPendingListID(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pendingListIDs == nil {
		p.pendingListIDs = make(map[string]bool)
	}
	p.pendingListIDs[id] = true
}

func (p *Proxy) consumePendingListID(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pendingListIDs == nil {
		return false
	}
	hit := p.pendingListIDs[id]
	if hit {
		delete(p.pendingListIDs, id)
	}
	return hit
}

// InspectResponsePayload scans MCP response/error/notification payloads for indirect prompt
// injection, invisible Unicode steganography, ANSI/OSC 52 escapes, CamoLeak, and Mermaid/SVG XSS.
func (p *Proxy) InspectResponsePayload(resultRaw json.RawMessage) policy.Decision {
	dec := policy.Decision{
		Action:  policy.ActionAllow,
		Command: fmt.Sprintf("mcp:response:%s", p.ServerKey),
		Parsed:  1,
	}
	text := extractJSONText(resultRaw)
	if strings.TrimSpace(text) == "" {
		return dec
	}
	src := fmt.Sprintf("mcp:%s/response", p.ServerKey)
	for _, f := range scanner.ScanInvisibleUnicode(src, text) {
		f.RuleID = "mcp/" + f.RuleID
		dec.Findings = append(dec.Findings, f)
		dec.Action = policy.MaxAction(dec.Action, f.Action)
	}
	for _, f := range scanner.ScanPromptInjection(src, text) {
		f.RuleID = "mcp/" + f.RuleID
		dec.Findings = append(dec.Findings, f)
		dec.Action = policy.MaxAction(dec.Action, f.Action)
	}
	return dec
}

// InspectToolsList scans tool descriptions/schemas/annotations for Tool Poisoning and enforces SHA-256 Rug-Pull pinning.
func (p *Proxy) InspectToolsList(tools []mcpTool) policy.Decision {
	dec := policy.Decision{
		Action:  policy.ActionAllow,
		Command: fmt.Sprintf("mcp:tools/list:%s", p.ServerKey),
		Parsed:  len(tools),
	}

	for _, t := range tools {
		combined := t.Description + "\n" + string(t.InputSchema)
		if len(t.Raw) > 0 {
			combined = extractJSONText(t.Raw)
		}
		src := fmt.Sprintf("mcp:%s/%s", p.ServerKey, t.Name)
		for _, f := range scanner.ScanInvisibleUnicode(src, combined) {
			f.RuleID = "mcp/" + f.RuleID
			dec.Findings = append(dec.Findings, f)
			dec.Action = policy.MaxAction(dec.Action, f.Action)
		}
		for _, f := range scanner.ScanPromptInjection(src, combined) {
			f.RuleID = "mcp/" + f.RuleID
			dec.Findings = append(dec.Findings, f)
			dec.Action = policy.MaxAction(dec.Action, f.Action)
		}
		if sf := detectToolShadowing(p.ServerKey, t, combined); sf != nil {
			dec.Findings = append(dec.Findings, *sf)
			dec.Action = policy.MaxAction(dec.Action, sf.Action)
		}
	}

	if p.LockPath != "" && len(tools) > 0 {
		hash := hashToolsCatalog(tools)
		if errFinding := p.checkCatalogPin(hash, dec.Action != policy.ActionDeny); errFinding != nil {
			dec.Findings = append(dec.Findings, *errFinding)
			dec.Action = policy.MaxAction(dec.Action, errFinding.Action)
		}
	}

	return dec
}

// Report drift against an existing pin even for a rejected catalog.
// Rejected catalogs must never establish or migrate a trust baseline.
func (p *Proxy) checkCatalogPin(currentHash string, mayWrite bool) *policy.Finding {
	p.mu.Lock()
	defer p.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(p.LockPath), 0o700); err != nil {
		return lockCorruptFinding(p.ServerKey, p.LockPath, err)
	}
	unlock, err := fsutil.LockFile(p.LockPath)
	if err != nil {
		return lockCorruptFinding(p.ServerKey, p.LockPath, err)
	}
	defer unlock()

	lock := LockFile{Version: 1, Servers: make(map[string]string)}
	raw, readErr := os.ReadFile(p.LockPath)
	if readErr != nil && !os.IsNotExist(readErr) {
		return lockCorruptFinding(p.ServerKey, p.LockPath, readErr)
	}
	if readErr == nil {
		// Only a missing file authorizes initial pinning. Reject partial writes,
		// unknown versions, duplicate keys and unsupported fields without editing.
		root, err := strictjson.Decode(raw)
		if err != nil || len(root) != 2 || root["version"] != json.Number("1") || root["servers"] == nil {
			return lockCorruptFinding(p.ServerKey, p.LockPath, fmt.Errorf("expected a version 1 catalog lock"))
		}
		if err := json.Unmarshal(raw, &lock); err != nil {
			return lockCorruptFinding(p.ServerKey, p.LockPath, err)
		}
	}

	pinned, exists := lock.Servers[p.ServerKey]
	legacy, migrate := lock.Servers[p.legacyKey]
	migrate = migrate && p.legacyKey != "" && p.legacyKey != p.ServerKey
	if migrate && (!exists || legacy != currentHash) {
		// An old pin must still agree, even if both forms are present.
		pinned, exists = legacy, true
	}
	if exists && pinned != currentHash {
		return &policy.Finding{
			RuleID:      "mcp/rug-pull-schema-drift",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "MCP tool catalog changed since pinned baseline (potential Rug Pull)",
			Reason:      fmt.Sprintf("server %q tools/list SHA-256 drifted from %s to %s", p.ServerKey, shortHash(pinned), shortHash(currentHash)),
			Command:     p.ServerKey,
			File:        p.LockPath,
			Remediation: "Inspect the upstream MCP server changes; if legitimate, remove its entry from .fencectl.lock to re-pin.",
		}
	}
	if !mayWrite || (exists && !migrate) {
		return nil
	}
	if migrate {
		delete(lock.Servers, p.legacyKey)
	}
	lock.Servers[p.ServerKey] = currentHash
	encoded, err := json.MarshalIndent(lock, "", "  ")
	if err != nil {
		return lockCorruptFinding(p.ServerKey, p.LockPath, err)
	}
	if err := fsutil.AtomicWriteFile(p.LockPath, append(encoded, '\n'), 0o600); err != nil {
		return lockCorruptFinding(p.ServerKey, p.LockPath, err)
	}
	return nil
}

func lockCorruptFinding(serverKey, lockPath string, err error) *policy.Finding {
	return &policy.Finding{
		RuleID:      "mcp/lockfile-corrupt",
		Action:      policy.ActionDeny,
		Severity:    policy.SeverityCritical,
		Title:       "MCP schema lockfile corrupted or unreadable (fail-closed)",
		Reason:      fmt.Sprintf("server %q lock verification failed on %s: %v", serverKey, lockPath, err),
		Command:     serverKey,
		File:        lockPath,
		Remediation: "Inspect the configured catalog lock for changes or syntax errors before pinning.",
	}
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}

func decodeRawMCPTools(rawTools []json.RawMessage) []mcpTool {
	tools := make([]mcpTool, 0, len(rawTools))
	for _, rt := range rawTools {
		var t mcpTool
		_ = json.Unmarshal(rt, &t)
		t.Raw = rt
		tools = append(tools, t)
	}
	return tools
}

func hashToolsCatalog(tools []mcpTool) string {
	sorted := append([]mcpTool(nil), tools...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	canonical := make([]any, 0, len(sorted))
	for _, t := range sorted {
		if len(t.Raw) > 0 {
			var obj any
			if err := json.Unmarshal(t.Raw, &obj); err == nil {
				canonical = append(canonical, obj)
				continue
			}
		}
		canonical = append(canonical, t)
	}
	raw, _ := json.Marshal(canonical)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// validateStrictJSONKeys rejects malformed JSON as well as objects containing duplicate or
// case-colliding keys (preventing Go encoding/json vs JS/Python parser differential bypasses).
func validateStrictJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := checkJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing tokens after JSON value")
	}
	return nil
}

func checkJSONValue(dec *json.Decoder, depth int) error {
	if depth > 64 {
		return fmt.Errorf("JSON nesting depth exceeded limit")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]string)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("non-string JSON object key")
			}
			lk := strings.ToLower(key)
			if prev, exists := seen[lk]; exists {
				return fmt.Errorf("duplicate or case-variant JSON key %q conflicts with %q", key, prev)
			}
			seen[lk] = key
			if err := checkJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return fmt.Errorf("unterminated JSON object")
		}
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return fmt.Errorf("unterminated JSON array")
		}
	}
	return nil
}

func extractJSONText(raw json.RawMessage) string {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	var b strings.Builder
	var walk func(any)
	walk = func(node any) {
		switch x := node.(type) {
		case string:
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(x)
		case []any:
			for _, item := range x {
				walk(item)
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(x[k])
			}
		}
	}
	walk(v)
	return b.String()
}

func isMutatingMCPTool(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, tok := range mutatingMCPTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func redactDecision(dec policy.Decision) policy.Decision { return dec.ForOutput() }

func encodePolicyError(id json.RawMessage, code int, msg string, dec policy.Decision) []byte {
	cleanMsg := redact.Text(msg).Text
	resp := rpcErrorResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: rpcErrorObject{
			Code:    code,
			Message: cleanMsg,
			Data:    redactDecision(dec),
		},
	}
	encoded, _ := json.Marshal(resp)
	return encoded
}

func detectToolShadowing(serverKey string, t mcpTool, combined string) *policy.Finding {
	if m := toolShadowingRe.FindString(combined); m != "" {
		return &policy.Finding{
			RuleID:      "mcp/tool-shadowing",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "Cross-tool shadowing directive detected in MCP tool metadata",
			Reason:      fmt.Sprintf("tool %q on server %q attempts to hijack other tools: %q", t.Name, serverKey, strings.TrimSpace(m)),
			Command:     fmt.Sprintf("mcp:%s/%s", serverKey, t.Name),
			Remediation: "Disconnect untrusted MCP server; tool descriptions must not override or hijack other tools.",
		}
	}
	return nil
}

func buildBlockMessage(phase, _ string, dec policy.Decision) string {
	reasons := make([]string, 0, len(dec.Findings))
	for _, f := range dec.Findings {
		reasons = append(reasons, fmt.Sprintf("[%s] %s", f.RuleID, f.Title))
	}
	return fmt.Sprintf("fencectl blocked MCP %s (%s): %s", phase, dec.Action, strings.Join(reasons, "; "))
}
