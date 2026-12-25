package sandbox

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pineandpeat/fencectl/internal/secretbroker"
)

// EgressProxy is a lightweight loopback HTTP/HTTPS CONNECT proxy that enforces a strict
// domain allowlist with anti-SSRF IP validation (blocking DNS rebinding to loopback,
// RFC1918 private ranges, and cloud instance metadata IPs).
// When SecretBroker is set, it swaps ephemeral opaque placeholders for real credentials
// strictly on bound domains and scrubs any echoed secrets from responses.
type EgressProxy struct {
	AllowedHosts []string
	AllowPrivate bool // false by default; only set true in unit tests talking to httptest on 127.0.0.1
	SecretBroker *secretbroker.Session

	mu        sync.Mutex
	listener  net.Listener
	server    *http.Server
	transport *http.Transport
	conns     map[net.Conn]struct{}
	wg        sync.WaitGroup
}

// Start binds the proxy on 127.0.0.1:0 and starts serving in the background.
func (ep *EgressProxy) Start() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("egress proxy listen: %w", err)
	}
	srv := &http.Server{
		Handler:           ep,
		ReadHeaderTimeout: 10 * time.Second,
	}
	ep.mu.Lock()
	ep.listener = ln
	ep.server = srv
	ep.transport = &http.Transport{DialContext: ep.safeDialContext}
	ep.conns = make(map[net.Conn]struct{})
	ep.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

// Close shuts down the egress proxy and tears down all active hijacked CONNECT tunnels.
func (ep *EgressProxy) Close() error {
	ep.mu.Lock()
	srv := ep.server
	tr := ep.transport
	active := make([]net.Conn, 0, len(ep.conns))
	for c := range ep.conns {
		active = append(active, c)
	}
	ep.mu.Unlock()

	var err error
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = srv.Shutdown(ctx)
	}
	for _, c := range active {
		_ = c.Close()
	}
	if tr != nil {
		tr.CloseIdleConnections()
	}
	done := make(chan struct{})
	go func() {
		ep.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
	}
	return err
}

func (ep *EgressProxy) trackConn(c net.Conn) {
	ep.mu.Lock()
	if ep.conns == nil {
		ep.conns = make(map[net.Conn]struct{})
	}
	ep.conns[c] = struct{}{}
	ep.mu.Unlock()
}

func (ep *EgressProxy) untrackConn(c net.Conn) {
	ep.mu.Lock()
	delete(ep.conns, c)
	ep.mu.Unlock()
}

// IsHostAllowed checks whether host matches at least one entry in AllowedHosts.
// Supports exact matches ("api.github.com") and wildcard subdomains ("*.npmjs.org").
// Rejects null bytes, ASCII control characters, and embedded whitespace (CVE-2026 null-byte host smuggling).
func (ep *EgressProxy) IsHostAllowed(host string) bool {
	if hasControlOrNull(host) {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || strings.ContainsAny(h, " \t\r\n/@\\") {
		return false
	}
	if bare, _, err := net.SplitHostPort(h); err == nil {
		h = bare
	}
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	for _, pat := range ep.AllowedHosts {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
				return true
			}
		} else if h == p {
			return true
		}
	}
	return false
}

func hasControlOrNull(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// ServeHTTP handles both HTTPS CONNECT tunnels and plain HTTP proxy requests.
func (ep *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		ep.handleConnect(w, r)
		return
	}
	ep.handleHTTP(w, r)
}

func (ep *EgressProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	hostPort := r.Host
	if !strings.Contains(hostPort, ":") {
		hostPort += ":443"
	}
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		http.Error(w, "fencectl: invalid CONNECT host", http.StatusBadRequest)
		return
	}
	if !ep.IsHostAllowed(host) {
		w.Header().Set("X-Fencectl-Blocked", "egress-host-denied")
		http.Error(w, fmt.Sprintf("fencectl egress proxy: host %q is not in --allow-host allowlist", host), http.StatusForbidden)
		return
	}

	targetConn, err := ep.safeDialContext(r.Context(), "tcp", hostPort)
	if err != nil {
		w.Header().Set("X-Fencectl-Blocked", "egress-dial-blocked")
		http.Error(w, fmt.Sprintf("fencectl egress proxy: %v", err), http.StatusForbidden)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = targetConn.Close()
		http.Error(w, "fencectl: proxy hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		_ = targetConn.Close()
		return
	}

	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	ep.trackConn(clientConn)
	ep.trackConn(targetConn)
	ep.wg.Add(2)
	go func() {
		defer ep.wg.Done()
		defer ep.untrackConn(targetConn)
		defer ep.untrackConn(clientConn)
		defer targetConn.Close()
		defer clientConn.Close()
		_, _ = io.Copy(targetConn, clientConn)
	}()
	go func() {
		defer ep.wg.Done()
		defer ep.untrackConn(clientConn)
		defer ep.untrackConn(targetConn)
		defer clientConn.Close()
		defer targetConn.Close()
		_, _ = io.Copy(clientConn, targetConn)
	}()
}

func (ep *EgressProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""

	// Zero-CA TLS-upgrading broker route:
	// http://127.0.0.1:<port>/https/<host>/<path> -> https://<host>/<path>
	// (and /http/<host>/<path> -> http://<host>/<path> when needed)
	if outReq.URL.Host == "" && (strings.HasPrefix(outReq.URL.Path, "/https/") || strings.HasPrefix(outReq.URL.Path, "/http/")) {
		scheme := "https"
		rest := strings.TrimPrefix(outReq.URL.Path, "/https/")
		if strings.HasPrefix(outReq.URL.Path, "/http/") {
			scheme = "http"
			rest = strings.TrimPrefix(outReq.URL.Path, "/http/")
		}
		targetHost, targetPath, hasSlash := strings.Cut(rest, "/")
		if targetHost == "" {
			http.Error(w, "fencectl egress proxy: missing target host in broker path", http.StatusBadRequest)
			return
		}
		if hasSlash {
			targetPath = "/" + targetPath
		} else {
			targetPath = "/"
		}
		outReq.URL = &url.URL{
			Scheme:   scheme,
			Host:     targetHost,
			Path:     targetPath,
			RawQuery: r.URL.RawQuery,
		}
		outReq.Host = targetHost
	}

	host := outReq.URL.Hostname()
	if host == "" {
		host = outReq.Host
	}
	if !ep.IsHostAllowed(host) {
		w.Header().Set("X-Fencectl-Blocked", "egress-host-denied")
		http.Error(w, fmt.Sprintf("fencectl egress proxy: host %q is not in --allow-host allowlist", host), http.StatusForbidden)
		return
	}

	if ep.SecretBroker != nil && ep.SecretBroker.Count() > 0 {
		if _, err := ep.SecretBroker.InjectRequest(outReq, host); err != nil {
			w.Header().Set("X-Fencectl-Blocked", "secret-broker-host-mismatch")
			http.Error(w, "fencectl: "+err.Error(), http.StatusForbidden)
			return
		}
		// Strip Accept-Encoding when scrubbing responses so upstream cannot hide echoed secrets in gzip.
		outReq.Header.Del("Accept-Encoding")
	}

	ep.mu.Lock()
	tr := ep.transport
	if tr == nil {
		tr = &http.Transport{DialContext: ep.safeDialContext}
		ep.transport = tr
	}
	ep.mu.Unlock()

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		w.Header().Set("X-Fencectl-Blocked", "egress-dial-blocked")
		http.Error(w, fmt.Sprintf("fencectl egress proxy: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if ep.SecretBroker != nil && ep.SecretBroker.Count() > 0 {
		const maxBrokerRespBytes = 16 * 1024 * 1024
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBrokerRespBytes))
		if readErr != nil {
			http.Error(w, "fencectl egress proxy: read upstream response failed", http.StatusBadGateway)
			return
		}
		scrubbed := ep.SecretBroker.ScrubBytes(body)
		for k, vals := range resp.Header {
			if strings.EqualFold(k, "Content-Length") {
				continue
			}
			for _, v := range vals {
				w.Header().Add(k, ep.SecretBroker.ScrubString(v))
			}
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(scrubbed)))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(scrubbed)
		return
	}

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (ep *EgressProxy) safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %q: %w", host, err)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	for _, ipAddr := range ips {
		ip := ipAddr.IP
		if !ep.AllowPrivate && isDisallowedEgressIP(ip) {
			return nil, fmt.Errorf("SSRF blocked: %q resolved to private/loopback/metadata IP %s", host, ip.String())
		}
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		err = dialErr
	}
	return nil, err
}

func isDisallowedEgressIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}
