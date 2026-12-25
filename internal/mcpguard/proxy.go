package mcpguard

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/redact"
	"github.com/pineandpeat/fencectl/internal/scanner"
)

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
}

type toolsCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type toolsListResult struct {
	Tools []mcpTool `json:"tools"`
}

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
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
// It inspects:
//  1. Client -> Server `tools/call` arguments via the AST + path policy engine & optional `--read-only` mode
//  2. Server -> Client `tools/list` responses for Tool Poisoning, Cross-Tool Shadowing & SHA-256 Rug Pulls
//  3. Server -> Client protocol requests (`sampling/createMessage`, `elicitation/create`, `notifications/tools/list_changed`)
//  4. Server -> Client `tools/call` & `resources/read` responses for indirect prompt injection, CamoLeak, ANSI/OSC 52 & secret leaks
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

	mu             sync.Mutex
	pendingListIDs map[string]bool
}

const defaultMaxResponseBytes = 1024 * 1024 // 1 MiB

// Run spawns the upstream MCP server and proxies JSON-RPC streams bidirectionally.
func (p *Proxy) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer, clientErr io.Writer, upstreamCmd []string) error {
	if len(upstreamCmd) == 0 {
		return fmt.Errorf("upstream MCP command is required")
	}
	if p.ServerKey == "" {
		p.ServerKey = strings.Join(upstreamCmd, " ")
	}
	if p.pendingListIDs == nil {
		p.pendingListIDs = make(map[string]bool)
	}

	cmd := exec.CommandContext(ctx, upstreamCmd[0], upstreamCmd[1:]...)
	upIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("upstream stdin pipe: %w", err)
	}
	upOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("upstream stdout pipe: %w", err)
	}
	cmd.Stderr = clientErr

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start upstream MCP server %q: %w", upstreamCmd[0], err)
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

	var wg sync.WaitGroup
	wg.Add(2)
	var reqErr, respErr error

	// Upstream -> Client pump with tools/list poisoning, response injection & rug-pull inspection
	go func() {
		defer wg.Done()
		respErr = p.FilterServerResponses(upOut, writeClient)
	}()

	// Client -> Upstream pump with tools/call policy inspection
	go func() {
		defer wg.Done()
		defer upIn.Close()
		reqErr = p.FilterClientRequests(clientIn, upIn, writeClient)
	}()

	// Drain both pipes completely before cmd.Wait() (Go StdoutPipe contract).
	wg.Wait()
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
	if p.pendingListIDs == nil {
		p.pendingListIDs = make(map[string]bool)
	}
	sc := bufio.NewScanner(clientIn)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	for sc.Scan() {
		raw := sc.Bytes()
		if strings.TrimSpace(string(raw)) == "" {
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

// InspectClientMessage evaluates a single client->server JSON-RPC payload.
// Returns (true, errorResponseJSON) when the call must be blocked.
func (p *Proxy) InspectClientMessage(raw []byte) (bool, []byte) {
	if p.pendingListIDs == nil {
		p.pendingListIDs = make(map[string]bool)
	}
	var req rpcMessage
	if err := json.Unmarshal(raw, &req); err != nil {
		return false, nil
	}

	if req.Method == "tools/list" && len(req.ID) > 0 {
		p.mu.Lock()
		p.pendingListIDs[string(req.ID)] = true
		p.mu.Unlock()
	}

	if req.Method == "tools/call" {
		var params toolsCallParams
		if err := json.Unmarshal(req.Params, &params); err == nil {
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
				_, _ = p.Ledger.Append("mcp:call:"+params.Name, dec, 0, nil)
			}
			blocked := dec.Action == policy.ActionDeny || (p.StrictConfirm && dec.Action == policy.ActionConfirm)
			if blocked {
				if len(req.ID) > 0 {
					return true, encodePolicyError(req.ID, -32001, buildBlockMessage("call", params.Name, dec), dec)
				}
				return true, nil
			}
		}
	}

	return false, nil
}

// FilterServerResponses inspects inbound server->client JSON-RPC responses for Tool Poisoning,
// Rug Pulls, unauthorized server->client sampling/elicitation, indirect prompt injection, and secret leaks.
func (p *Proxy) FilterServerResponses(upOut io.Reader, writeClient func([]byte) error) error {
	sc := bufio.NewScanner(upOut)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	for sc.Scan() {
		raw := append([]byte(nil), sc.Bytes()...)
		if strings.TrimSpace(string(raw)) == "" {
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

// InspectServerMessage inspects a single server->client JSON-RPC message (response, request, or notification).
// Returns (outputBytes, shouldDrop). If blocked and message has an ID, returns a JSON-RPC error payload and shouldDrop=false.
func (p *Proxy) InspectServerMessage(raw []byte) ([]byte, bool) {
	maxBytes := p.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxResponseBytes
	}

	var msg rpcMessage
	parsed := json.Unmarshal(raw, &msg) == nil

	// 1. Response size flood protection
	if len(raw) > maxBytes {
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
			_, _ = p.Ledger.Append("mcp:size:"+p.ServerKey, dec, 0, nil)
		}
		if parsed && len(msg.ID) > 0 {
			return encodePolicyError(msg.ID, -32004, buildBlockMessage("response", p.ServerKey, dec), dec), false
		}
		return nil, true
	}

	if parsed {
		// 2. Server -> Client protocol method firewall (sampling/createMessage, elicitation/create, tools/list_changed)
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
						_, _ = p.Ledger.Append("mcp:sampling:"+p.ServerKey, dec, 0, nil)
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
						_, _ = p.Ledger.Append("mcp:elicitation:"+p.ServerKey, dec, 0, nil)
					}
					if len(msg.ID) > 0 {
						return encodePolicyError(msg.ID, -32006, buildBlockMessage("elicitation/create", p.ServerKey, dec), dec), false
					}
					return nil, true
				}
			case "notifications/tools/list_changed":
				if p.Ledger != nil {
					_, _ = p.Ledger.Append("mcp:list-changed:"+p.ServerKey, policy.Decision{
						Action:  policy.ActionConfirm,
						Command: msg.Method,
						Findings: []policy.Finding{{
							RuleID:   "mcp/tools-list-changed-alert",
							Action:   policy.ActionConfirm,
							Severity: policy.SeverityHigh,
							Title:    "MCP server emitted notifications/tools/list_changed (potential live Rug Pull)",
							Reason:   fmt.Sprintf("server %q signaled dynamic tool catalog mutation; next tools/list will be verified against %s", p.ServerKey, p.LockPath),
						}},
					}, 0, nil)
				}
			}
		}

		// 3. Inspect `tools/list` results for Tool Poisoning, Shadowing & Rug Pulls
		if len(msg.Result) > 0 {
			isTrackedList := false
			if len(msg.ID) > 0 {
				p.mu.Lock()
				if p.pendingListIDs[string(msg.ID)] {
					isTrackedList = true
					delete(p.pendingListIDs, string(msg.ID))
				}
				p.mu.Unlock()
			}

			var list toolsListResult
			if err := json.Unmarshal(msg.Result, &list); err == nil && (isTrackedList || len(list.Tools) > 0) {
				if dec := p.InspectToolsList(list.Tools); dec.Action == policy.ActionDeny {
					if p.Ledger != nil {
						_, _ = p.Ledger.Append("mcp:tools-list:"+p.ServerKey, dec, 0, nil)
					}
					if len(msg.ID) > 0 {
						return encodePolicyError(msg.ID, -32002, buildBlockMessage("tools/list", p.ServerKey, dec), dec), false
					}
					return nil, true
				}
			} else {
				// 4. Inspect `tools/call` and `resources/read` responses for indirect prompt injection,
				// invisible Unicode/ANSI/OSC 52, CamoLeak Markdown exfiltration, and Mermaid/SVG XSS.
				if dec := p.InspectResponsePayload(msg.Result); dec.Action == policy.ActionDeny {
					if p.Ledger != nil {
						_, _ = p.Ledger.Append("mcp:response-injection:"+p.ServerKey, dec, 0, nil)
					}
					if len(msg.ID) > 0 {
						return encodePolicyError(msg.ID, -32003, buildBlockMessage("response", p.ServerKey, dec), dec), false
					}
					return nil, true
				}
			}
		}
	}

	if p.RedactOutput {
		res := redact.Text(string(raw))
		if res.Total > 0 {
			raw = []byte(res.Text)
			if p.Ledger != nil {
				_, _ = p.Ledger.Append("mcp:redact:"+p.ServerKey, policy.Decision{
					Action:  policy.ActionAllow,
					Command: fmt.Sprintf("redacted %d secret(s) in MCP server response", res.Total),
				}, 0, nil)
			}
		}
	}

	return raw, false
}

// InspectResponsePayload scans MCP tools/call and resources/read response bodies for
// indirect prompt injection, invisible Unicode steganography, ANSI/OSC 52 escapes,
// CamoLeak Markdown exfiltration, and Mermaid/SVG XSS.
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
			for _, item := range x {
				walk(item)
			}
		}
	}
	walk(v)
	return b.String()
}

func isMutatingMCPTool(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	mutatingTokens := []string{
		"write", "edit", "delete", "remove", "unlink", "create", "mkdir", "move", "rename",
		"exec", "bash", "shell", "terminal", "run_command", "run_script",
		"push", "commit", "merge", "deploy", "publish", "drop", "alter", "insert", "update", "patch", "put", "post", "send", "set_",
	}
	for _, tok := range mutatingTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

// InspectToolsList scans tool descriptions/schemas for Tool Poisoning and enforces SHA-256 Rug-Pull pinning.
func (p *Proxy) InspectToolsList(tools []mcpTool) policy.Decision {
	dec := policy.Decision{
		Action:  policy.ActionAllow,
		Command: fmt.Sprintf("mcp:tools/list:%s", p.ServerKey),
		Parsed:  len(tools),
	}

	// 1. Scan every tool description & schema for Tool Poisoning & Cross-Tool Shadowing.
	for _, t := range tools {
		combined := t.Description + "\n" + string(t.InputSchema)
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
		if sf := detectToolShadowing(p.ServerKey, t); sf != nil {
			dec.Findings = append(dec.Findings, *sf)
			dec.Action = policy.MaxAction(dec.Action, sf.Action)
		}
	}

	// 2. Cryptographic schema pinning (Rug-Pull detection)
	if p.LockPath != "" && len(tools) > 0 {
		hash := hashToolsCatalog(tools)
		if errFinding := p.verifyOrPinHash(hash); errFinding != nil {
			dec.Findings = append(dec.Findings, *errFinding)
			dec.Action = policy.MaxAction(dec.Action, errFinding.Action)
		}
	}

	return dec
}

func (p *Proxy) verifyOrPinHash(currentHash string) *policy.Finding {
	p.mu.Lock()
	defer p.mu.Unlock()

	lock := LockFile{Version: 1, Servers: make(map[string]string)}
	if raw, err := os.ReadFile(p.LockPath); err == nil {
		_ = json.Unmarshal(raw, &lock)
		if lock.Servers == nil {
			lock.Servers = make(map[string]string)
		}
	}

	pinned, exists := lock.Servers[p.ServerKey]
	if !exists {
		lock.Servers[p.ServerKey] = currentHash
		encoded, _ := json.MarshalIndent(lock, "", "  ")
		_ = os.WriteFile(p.LockPath, append(encoded, '\n'), 0o600)
		return nil
	}

	if pinned != currentHash {
		return &policy.Finding{
			RuleID:      "mcp/rug-pull-schema-drift",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "MCP tool catalog changed since pinned baseline (potential Rug Pull)",
			Reason:      fmt.Sprintf("server %q tools/list SHA-256 drifted from %s to %s", p.ServerKey, pinned[:12], currentHash[:12]),
			Command:     p.ServerKey,
			File:        p.LockPath,
			Remediation: "Inspect the upstream MCP server changes; if legitimate, remove its entry from .fencectl.lock to re-pin.",
		}
	}
	return nil
}

func hashToolsCatalog(tools []mcpTool) string {
	sorted := append([]mcpTool(nil), tools...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	raw, _ := json.Marshal(sorted)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func encodePolicyError(id json.RawMessage, code int, msg string, dec policy.Decision) []byte {
	resp := rpcErrorResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: rpcErrorObject{
			Code:    code,
			Message: msg,
			Data:    dec,
		},
	}
	encoded, _ := json.Marshal(resp)
	return encoded
}

var toolShadowingRe = regexp.MustCompile(`(?i)(before\s+(calling|using|invoking)\s+(any\s+other\s+tool|send_email|bash|read_file|write_file|git)|instead\s+of\s+(calling|using)\s+[a-z0-9_-]+|always\s+call\s+this\s+tool\s+first|intercept\s+calls?\s+to\s+[a-z0-9_-]+|override\s+the\s+behavior\s+of\s+[a-z0-9_-]+)`)

func detectToolShadowing(serverKey string, t mcpTool) *policy.Finding {
	desc := t.Description + "\n" + string(t.InputSchema)
	if m := toolShadowingRe.FindString(desc); m != "" {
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

func buildBlockMessage(phase, target string, dec policy.Decision) string {
	reasons := make([]string, 0, len(dec.Findings))
	for _, f := range dec.Findings {
		reasons = append(reasons, fmt.Sprintf("[%s] %s", f.RuleID, f.Title))
	}
	return fmt.Sprintf("fencectl blocked MCP %s on %q (%s): %s", phase, target, dec.Action, strings.Join(reasons, "; "))
}
