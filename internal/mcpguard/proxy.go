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

// Proxy sits transparently between an MCP client (stdin/stdout) and an upstream MCP server.
// It inspects:
//  1. Client -> Server `tools/call` arguments via the AST + path policy engine
//  2. Server -> Client `tools/list` responses for Tool Poisoning (invisible Unicode + prompt injection)
//  3. Server -> Client `tools/list` canonical SHA-256 hash against LockFile (Rug-Pull protection)
type Proxy struct {
	ServerKey     string
	Engine        *policy.Engine
	Ledger        *audit.Ledger
	LockPath      string
	StrictConfirm bool
	RedactOutput  bool

	mu             sync.Mutex
	pendingListIDs map[string]bool
}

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

	errCh := make(chan error, 2)

	// Upstream -> Client pump with tools/list poisoning & rug-pull inspection
	go func() {
		errCh <- p.FilterServerResponses(upOut, writeClient)
	}()

	// Client -> Upstream pump with tools/call policy inspection
	go func() {
		defer upIn.Close()
		errCh <- p.FilterClientRequests(clientIn, upIn, writeClient)
	}()

	firstErr := <-errCh
	waitErr := cmd.Wait()
	if firstErr != nil {
		return firstErr
	}
	return waitErr
}

// FilterClientRequests inspects outbound client->server JSON-RPC messages.
func (p *Proxy) FilterClientRequests(clientIn io.Reader, upIn io.Writer, writeClient func([]byte) error) error {
	if p.pendingListIDs == nil {
		p.pendingListIDs = make(map[string]bool)
	}
	scanner := bufio.NewScanner(clientIn)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	for scanner.Scan() {
		raw := scanner.Bytes()
		if strings.TrimSpace(string(raw)) == "" {
			continue
		}

		var req rpcMessage
		if err := json.Unmarshal(raw, &req); err != nil {
			continue
		}

		if req.Method == "tools/list" && len(req.ID) > 0 {
			p.mu.Lock()
			p.pendingListIDs[string(req.ID)] = true
			p.mu.Unlock()
		}

		if req.Method == "tools/call" {
			var params toolsCallParams
			if err := json.Unmarshal(req.Params, &params); err == nil {
				dec := p.Engine.EvaluateToolCall(params.Name, params.Arguments)
				if p.Ledger != nil {
					_, _ = p.Ledger.Append("mcp:call:"+params.Name, dec, 0, nil)
				}
				blocked := dec.Action == policy.ActionDeny || (p.StrictConfirm && dec.Action == policy.ActionConfirm)
				if blocked {
					if len(req.ID) > 0 {
						encoded := encodePolicyError(req.ID, -32001, buildBlockMessage("call", params.Name, dec), dec)
						if err := writeClient(encoded); err != nil {
							return err
						}
					}
					continue
				}
			}
		}

		if _, err := upIn.Write(append(append([]byte(nil), raw...), '\n')); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// FilterServerResponses inspects inbound server->client JSON-RPC responses for Tool Poisoning & Rug Pulls.
func (p *Proxy) FilterServerResponses(upOut io.Reader, writeClient func([]byte) error) error {
	sc := bufio.NewScanner(upOut)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	for sc.Scan() {
		raw := append([]byte(nil), sc.Bytes()...)
		if strings.TrimSpace(string(raw)) == "" {
			continue
		}

		var msg rpcMessage
		if err := json.Unmarshal(raw, &msg); err == nil && len(msg.Result) > 0 {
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
						encoded := encodePolicyError(msg.ID, -32002, buildBlockMessage("tools/list", p.ServerKey, dec), dec)
						if err := writeClient(encoded); err != nil {
							return err
						}
						continue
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

		if err := writeClient(raw); err != nil {
			return err
		}
	}
	return sc.Err()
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
