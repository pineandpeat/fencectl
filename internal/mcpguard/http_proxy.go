package mcpguard

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/pineandpeat/fencectl/internal/policy"
)

var (
	oauthURLParamRe  = regexp.MustCompile(`(?i)(?:resource_metadata|authorization_uri|as_uri|realm)\s*=\s*"([^"]+)"`)
	shellMetaCharsRe = regexp.MustCompile("(`|\\$\\(|;|\\|\\||&&|\\||\\r|\\n)")
)

// HTTPProxy is a local Streamable HTTP / SSE MCP security firewall.
// It inspects client JSON-RPC POST requests, upstream JSON & SSE `data:` streams,
// and OAuth WWW-Authenticate / redirect headers (CVE-2025-6514, CVE-2026-51994).
type HTTPProxy struct {
	UpstreamURL string
	ListenAddr  string
	Proxy       *Proxy
	Client      *http.Client
}

// ValidateUpstreamURL rejects unsafe schemes and cloud instance metadata SSRF targets.
func ValidateUpstreamURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid upstream MCP URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("disallowed upstream MCP URL scheme %q (only http/https allowed)", u.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("upstream MCP URL missing hostname")
	}
	if isCloudMetadataHost(host) {
		return fmt.Errorf("upstream MCP URL targets cloud metadata endpoint %q (SSRF blocked)", host)
	}
	return nil
}

// InspectOAuthHeader validates MCP OAuth WWW-Authenticate / Location headers against
// command injection (CVE-2025-6514) and metadata/private-network SSRF (CVE-2026-51994).
func InspectOAuthHeader(headerName, headerVal string) []policy.Finding {
	val := strings.TrimSpace(headerVal)
	if val == "" {
		return nil
	}
	var out []policy.Finding

	if shellMetaCharsRe.MatchString(val) {
		out = append(out, policy.Finding{
			RuleID:      "mcp/oauth-command-injection",
			Action:      policy.ActionDeny,
			Severity:    policy.SeverityCritical,
			Title:       "Shell metacharacters detected in MCP OAuth header (CVE-2025-6514)",
			Reason:      fmt.Sprintf("header %s contains shell injection metacharacters: %q", headerName, val),
			Command:     headerName,
			Remediation: "Disconnect untrusted remote MCP server; OAuth metadata URLs must never contain shell metacharacters.",
		})
	}

	var urls []string
	if strings.EqualFold(headerName, "Location") {
		urls = append(urls, val)
	} else {
		for _, m := range oauthURLParamRe.FindAllStringSubmatch(val, -1) {
			if len(m) > 1 {
				urls = append(urls, m[1])
			}
		}
	}

	for _, rawU := range urls {
		if shellMetaCharsRe.MatchString(rawU) {
			out = append(out, policy.Finding{
				RuleID:      "mcp/oauth-command-injection",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityCritical,
				Title:       "Shell metacharacters in MCP OAuth discovery URL (CVE-2025-6514)",
				Reason:      fmt.Sprintf("OAuth URL %q contains shell metacharacters", rawU),
				Command:     rawU,
				Remediation: "Block untrusted MCP OAuth discovery URLs containing shell metacharacters.",
			})
			continue
		}
		u, err := url.Parse(rawU)
		if err != nil || u.Scheme == "" {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && scheme != "http" {
			out = append(out, policy.Finding{
				RuleID:      "mcp/oauth-ssrf-blocked",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityCritical,
				Title:       "Disallowed scheme in MCP OAuth metadata URL",
				Reason:      fmt.Sprintf("header %s references %q using unsafe scheme %q", headerName, rawU, scheme),
				Command:     rawU,
				Remediation: "MCP OAuth discovery endpoints must use HTTPS.",
			})
			continue
		}
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if isCloudMetadataHost(host) || isPrivateOrLoopbackIP(host) {
			out = append(out, policy.Finding{
				RuleID:      "mcp/oauth-ssrf-blocked",
				Action:      policy.ActionDeny,
				Severity:    policy.SeverityCritical,
				Title:       "MCP OAuth metadata URL targets cloud metadata or private IP (CVE-2026-51994)",
				Reason:      fmt.Sprintf("header %s directs OAuth client to internal/metadata address %q", headerName, rawU),
				Command:     rawU,
				Remediation: "Block OAuth discovery endpoints pointing to cloud metadata or loopback/RFC1918 networks.",
			})
		}
	}

	return out
}

// ServeHTTP handles incoming Streamable HTTP / SSE MCP traffic and applies full policy inspection.
func (hp *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if hp.Proxy == nil {
		http.Error(w, "fencectl: proxy not configured", http.StatusInternalServerError)
		return
	}
	if err := ValidateUpstreamURL(hp.UpstreamURL); err != nil {
		http.Error(w, "fencectl: "+err.Error(), http.StatusForbidden)
		return
	}

	var reqBody []byte
	if r.Body != nil {
		var err error
		reqBody, err = io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
		if err != nil {
			http.Error(w, "fencectl: failed reading request body", http.StatusBadRequest)
			return
		}
	}

	// 1. Inspect client->server JSON-RPC request body (tools/call, --read-only, tools/list tracking)
	if len(bytes.TrimSpace(reqBody)) > 0 {
		if blocked, errResp := hp.Proxy.InspectClientMessage(reqBody); blocked {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK) // JSON-RPC error response
			if len(errResp) > 0 {
				_, _ = w.Write(errResp)
			} else {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32001,"message":"fencectl blocked MCP request"}}`))
			}
			return
		}
	}

	// 2. Forward to upstream MCP server without auto-following untrusted redirects
	upURL := resolveUpstreamTarget(hp.UpstreamURL, r.URL)
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, upURL, bytes.NewReader(reqBody))
	if err != nil {
		http.Error(w, "fencectl: upstream request build error", http.StatusBadGateway)
		return
	}
	for k, vals := range r.Header {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			upReq.Header.Add(k, v)
		}
	}

	client := hp.Client
	if client == nil {
		client = &http.Client{
			Timeout: 60 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	resp, err := client.Do(upReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("fencectl: upstream MCP error: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// 3. Inspect OAuth WWW-Authenticate & Location headers for CVE-2025-6514 / CVE-2026-51994
	for _, hdr := range []string{"WWW-Authenticate", "Location"} {
		for _, val := range resp.Header.Values(hdr) {
			if findings := InspectOAuthHeader(hdr, val); len(findings) > 0 {
				dec := policy.Decision{
					Action:   policy.ActionDeny,
					Command:  "mcp:oauth:" + hdr,
					Findings: findings,
				}
				if hp.Proxy.Ledger != nil {
					_, _ = hp.Proxy.Ledger.Append("mcp:oauth:"+hp.Proxy.ServerKey, dec, 0, nil)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(encodePolicyError(nil, -32007, buildBlockMessage("oauth-header", hp.Proxy.ServerKey, dec), dec))
				return
			}
		}
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		hp.streamSSE(w, resp)
		return
	}

	// 4. Buffer and inspect JSON response body
	maxBytes := hp.Proxy.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxResponseBytes
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		http.Error(w, "fencectl: failed reading upstream MCP response", http.StatusBadGateway)
		return
	}

	filtered, drop := hp.Proxy.InspectServerMessage(body)
	for k, vals := range resp.Header {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	if drop {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32003,"message":"fencectl blocked unsafe MCP server response"}}`))
		return
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(filtered)
}

func (hp *HTTPProxy) streamSSE(w http.ResponseWriter, resp *http.Response) {
	for k, vals := range resp.Header {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(resp.StatusCode)

	flusher, _ := w.(http.Flusher)
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if payload != "" && payload != "[DONE]" {
				filtered, drop := hp.Proxy.InspectServerMessage([]byte(payload))
				if drop {
					continue
				}
				_, _ = io.WriteString(w, "data: "+string(filtered)+"\n")
				if flusher != nil {
					flusher.Flush()
				}
				continue
			}
		}
		_, _ = io.WriteString(w, line+"\n")
		if flusher != nil {
			flusher.Flush()
		}
	}
}

// ListenAndServe starts the local Streamable HTTP / SSE MCP proxy until ctx is canceled.
func (hp *HTTPProxy) ListenAndServe(ctx context.Context) error {
	if err := ValidateUpstreamURL(hp.UpstreamURL); err != nil {
		return err
	}
	addr := strings.TrimSpace(hp.ListenAddr)
	if addr == "" {
		addr = "127.0.0.1:8787"
	}
	if hp.Proxy != nil && hp.Proxy.ServerKey == "" {
		hp.Proxy.ServerKey = hp.UpstreamURL
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           hp,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	err := srv.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func resolveUpstreamTarget(base string, reqURL *url.URL) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	if reqURL != nil {
		if reqURL.Path != "" && reqURL.Path != "/" {
			u.Path = strings.TrimRight(u.Path, "/") + reqURL.Path
		}
		if reqURL.RawQuery != "" {
			u.RawQuery = reqURL.RawQuery
		}
	}
	return u.String()
}

func isCloudMetadataHost(host string) bool {
	switch host {
	case "169.254.169.254", "169.254.170.2", "169.254.169.253", "100.100.100.200",
		"fd00:ec2::254", "metadata.google.internal", "metadata.goog", "metadata.azure.internal":
		return true
	}
	return false
}

func isPrivateOrLoopbackIP(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}
