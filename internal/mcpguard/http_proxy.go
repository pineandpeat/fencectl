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
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pineandpeat/fencectl/internal/policy"
)

var (
	// Match both RFC 9110 quoted-string and unquoted token auth-param values.
	oauthURLParamRe  = regexp.MustCompile(`(?i)(?:resource_metadata|authorization_uri|as_uri|realm)\s*=\s*(?:"([^"]+)"|([^\s,;]+))`)
	shellMetaCharsRe = regexp.MustCompile("(`|\\$\\(|;|\\|\\||&&|\\||\\r|\\n)")
)

// HTTPProxy is a local Streamable HTTP / SSE MCP security firewall.
// It inspects client JSON-RPC POST requests, upstream JSON & multi-line SSE streams,
// and OAuth WWW-Authenticate / redirect headers (CVE-2025-6514, CVE-2026-51994).
type HTTPProxy struct {
	UpstreamURL string
	ListenAddr  string
	Proxy       *Proxy
	Client      *http.Client

	clientOnce    sync.Once
	defaultClient *http.Client
}

func (hp *HTTPProxy) httpClient() *http.Client {
	hp.clientOnce.Do(func() {
		noRedirect := func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		if hp.Client != nil {
			cp := *hp.Client
			cp.CheckRedirect = noRedirect
			hp.defaultClient = &cp
			return
		}
		hp.defaultClient = &http.Client{
			Timeout:       60 * time.Second,
			CheckRedirect: noRedirect,
		}
	})
	return hp.defaultClient
}

// ValidateUpstreamURL rejects unsafe schemes and cloud instance metadata SSRF targets.
func ValidateUpstreamURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid upstream MCP URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("disallowed upstream MCP URL scheme %q (only http/https allowed)", u.Scheme)
	}
	host := canonicalHostName(u.Hostname())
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
	return InspectOAuthHeaderWithBase(headerName, headerVal, "")
}

// InspectOAuthHeaderWithBase resolves scheme-relative Location headers against baseURL before checking SSRF.
func InspectOAuthHeaderWithBase(headerName, headerVal, baseURL string) []policy.Finding {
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
			if len(m) > 1 && m[1] != "" {
				urls = append(urls, m[1])
			} else if len(m) > 2 && m[2] != "" {
				urls = append(urls, m[2])
			}
		}
	}

	var baseParsed *url.URL
	if baseURL != "" {
		baseParsed, _ = url.Parse(baseURL)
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
		if err != nil {
			continue
		}
		// Resolve scheme-relative redirects like `Location: //169.254.169.254/latest/meta-data/`
		if u.Scheme == "" && strings.HasPrefix(rawU, "//") {
			if baseParsed != nil {
				u = baseParsed.ResolveReference(u)
			} else {
				u, _ = url.Parse("https:" + rawU)
			}
		}
		if u == nil || u.Scheme == "" {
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
		host := canonicalHostName(u.Hostname())
		if isCloudMetadataHost(host) || isPrivateOrLoopbackHost(host) {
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

// A browser Origin, when supplied, must be exactly the local proxy's
// origin. A command-line MCP client normally sends no Origin header.
func sameLocalOrigin(r *http.Request) bool {
	values := r.Header.Values("Origin")
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 {
		return false
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil || !loopbackHost(host) {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return strings.EqualFold(values[0], scheme+"://"+r.Host)
}
func loopbackHost(host string) bool {
	return strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
}

// Strip hop-by-hop fields in both directions, including any additional
// names explicitly listed by Connection (RFC 9110 section 7.6.1).
func copyEndToEnd(dst, src http.Header, response bool) {
	hop := make(map[string]bool)
	for _, value := range src.Values("Connection") {
		for _, k := range strings.Split(value, ",") {
			hop[strings.ToLower(strings.TrimSpace(k))] = true
		}
	}
	for k, values := range src {
		if hop[strings.ToLower(k)] || isStrippedForwardHeader(k) || (response && strings.EqualFold(k, "Content-Encoding")) {
			continue
		}
		for _, v := range values {
			dst.Add(k, v)
		}
	}
}

// ServeHTTP handles incoming Streamable HTTP / SSE MCP traffic and applies full policy inspection.
func (hp *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !sameLocalOrigin(r) {
		http.Error(w, "fencectl: invalid MCP origin", http.StatusForbidden)
		return
	}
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
		const maxRequestBytes = 16 << 20
		reqBody, err = io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
		if len(reqBody) > maxRequestBytes {
			http.Error(w, "fencectl: request exceeds MCP limit", http.StatusRequestEntityTooLarge)
			return
		}
		if err != nil {
			http.Error(w, "fencectl: failed reading request body", http.StatusBadRequest)
			return
		}
	}

	// 1. Inspect client->server JSON-RPC request body (tools/call, --read-only, batches, strict JSON)
	if len(bytes.TrimSpace(reqBody)) > 0 {
		if blocked, errResp := hp.Proxy.InspectClientMessage(reqBody); blocked {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if len(errResp) > 0 {
				_, _ = w.Write(errResp)
			} else {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32001,"message":"fencectl blocked MCP request"}}`))
			}
			return
		}
	}

	// 2. Forward to upstream without copying Accept-Encoding or hop-by-hop headers, so Go's
	// http.Transport negotiates & decompresses gzip transparently before inspection.
	upURL := resolveUpstreamTarget(hp.UpstreamURL, r.URL)
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, upURL, bytes.NewReader(reqBody))
	if err != nil {
		http.Error(w, "fencectl: upstream request build error", http.StatusBadGateway)
		return
	}
	copyEndToEnd(upReq.Header, r.Header, false)

	resp, err := hp.httpClient().Do(upReq)
	if err != nil {
		http.Error(w, "fencectl: upstream MCP request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Fail closed if upstream still returned an opaque non-identity Content-Encoding (e.g. br/zstd)
	// that Go's Transport did not decompress, preventing compressed bypass of response inspection.
	for _, encoding := range resp.Header.Values("Content-Encoding") {
		if ce := strings.ToLower(strings.TrimSpace(encoding)); ce != "" && ce != "identity" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32008,"message":"fencectl blocked compressed MCP response with unsupported Content-Encoding"}}`))
			return
		}

	}
	// 3. Inspect OAuth WWW-Authenticate & Location headers for CVE-2025-6514 / CVE-2026-51994
	for _, hdr := range []string{"WWW-Authenticate", "Location"} {
		for _, val := range resp.Header.Values(hdr) {
			if findings := InspectOAuthHeaderWithBase(hdr, val, upURL); len(findings) > 0 {
				dec := policy.Decision{
					Action:   policy.ActionDeny,
					Command:  "mcp:oauth:" + hdr,
					Findings: findings,
				}
				if hp.Proxy.Ledger != nil {
					hp.Proxy.Ledger.Record(os.Stderr, "mcp:oauth:"+hp.Proxy.ServerKey, dec, 0, nil, "")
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

	// A successful notification can have no RPC body (MCP Streamable HTTP).
	if len(body) == 0 && (resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent || r.Method == http.MethodHead) {
		copyResponseHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		return
	}
	filtered, drop := hp.Proxy.InspectServerMessage(body)
	copyResponseHeaders(w.Header(), resp.Header)
	if drop {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32003,"message":"fencectl blocked unsafe MCP server response"}}`))
		return
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(filtered)
}

// streamSSE implements a spec-compliant SSE line splitter (CRLF, CR, LF) that buffers
// multi-line `data:` events until each blank line, inspects the complete assembled JSON
// payload as one unit, and re-emits it as a single verified `data:` line.
func (hp *HTTPProxy) streamSSE(w http.ResponseWriter, resp *http.Response) {
	copyResponseHeaders(w.Header(), resp.Header)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(resp.StatusCode)

	flusher, _ := w.(http.Flusher)
	sc := bufio.NewScanner(resp.Body)
	// Bound the assembled event, including metadata and line separators.
	// An overlong event terminates the stream after the last complete event.
	maxBytes := hp.Proxy.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxResponseBytes
	}
	eventBytes := 0
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	sc.Split(scanSSELines)

	var eventMeta []string
	var dataLines []string

	flushEvent := func() {
		if len(dataLines) == 0 && len(eventMeta) == 0 {
			return
		}
		if len(dataLines) > 0 {
			joined := strings.Join(dataLines, "\n")
			trimmed := strings.TrimSpace(joined)
			if trimmed == "[DONE]" {
				for _, m := range eventMeta {
					_, _ = io.WriteString(w, m+"\n")
				}
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
			} else if trimmed != "" {
				filtered, drop := hp.Proxy.InspectServerMessage([]byte(trimmed))
				if !drop {
					for _, m := range eventMeta {
						_, _ = io.WriteString(w, m+"\n")
					}
					// Compact single-line emit prevents downstream re-splitting.
					oneLine := strings.ReplaceAll(strings.ReplaceAll(string(filtered), "\r", ""), "\n", "")
					_, _ = io.WriteString(w, "data: "+oneLine+"\n\n")
				}
			}
		} else {
			for _, m := range eventMeta {
				_, _ = io.WriteString(w, m+"\n")
			}
			_, _ = io.WriteString(w, "\n")
		}
		if flusher != nil {
			flusher.Flush()
		}
		eventMeta = eventMeta[:0]
		dataLines = dataLines[:0]
	}

	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flushEvent()
			eventBytes = 0
			continue
		}
		if strings.HasPrefix(line, ":") {
			// SSE comment / keepalive
			continue
		}
		if len(line) >= maxBytes-eventBytes {
			return
		}
		eventBytes += len(line) + 1
		if strings.HasPrefix(line, "data:") {
			val := strings.TrimPrefix(line, "data:")
			if strings.HasPrefix(val, " ") {
				val = val[1:]
			}
			dataLines = append(dataLines, val)
			continue
		}
		eventMeta = append(eventMeta, line)
	}
	// WHATWG SSE discards pending data on EOF, including read errors.
}

// scanSSELines splits on CRLF, LF, or bare CR per the WHATWG Server-Sent Events specification.
func scanSSELines(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	for i := 0; i < len(data); i++ {
		if data[i] == '\n' {
			return i + 1, data[:i], nil
		}
		if data[i] == '\r' {
			if i+1 < len(data) {
				if data[i+1] == '\n' {
					return i + 2, data[:i], nil
				}
				return i + 1, data[:i], nil
			}
			if atEOF {
				return i + 1, data[:i], nil
			}
			return 0, nil, nil
		}
	}
	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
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
		hp.Proxy.setImplicitKey("http", hp.UpstreamURL, []string{hp.UpstreamURL})
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil || !loopbackHost(host) {
		return fmt.Errorf("HTTP MCP listener requires a loopback host and port")
	}
	if strings.EqualFold(host, "localhost") {
		addr = net.JoinHostPort("127.0.0.1", port)
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           hp,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
	}
	stop := context.AfterFunc(ctx, func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if srv.Shutdown(shutCtx) != nil {
			_ = srv.Close()
		}
	})
	defer stop()
	defer hp.httpClient().CloseIdleConnections()
	err = srv.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func isStrippedForwardHeader(k string) bool {
	switch strings.ToLower(k) {
	case "host", "content-length", "accept-encoding", "connection", "keep-alive",
		"proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	}
	return false
}

func copyResponseHeaders(dst, src http.Header) { copyEndToEnd(dst, src, true) }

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

func canonicalHostName(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if ip := policy.ParseIPFlexible(h); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		return ip.String()
	}
	return h
}

func isCloudMetadataHost(host string) bool {
	switch host {
	case "169.254.169.254", "169.254.170.2", "169.254.169.253", "100.100.100.200",
		"fd00:ec2::254", "metadata.google.internal", "metadata.goog", "metadata.azure.internal":
		return true
	}
	return false
}

func isPrivateOrLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".nip.io") || strings.HasSuffix(host, ".sslip.io") || strings.HasSuffix(host, ".localtest.me") {
		return true
	}
	ip := policy.ParseIPFlexible(host)
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}
