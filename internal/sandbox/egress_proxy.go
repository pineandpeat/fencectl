package sandbox

import (
	"context"
	"errors"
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

var errPrivateAddress = errors.New("SSRF blocked: private, loopback or metadata address")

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
	closed    bool
}

// Start binds the proxy on 127.0.0.1:0 and starts serving in the background.
func (ep *EgressProxy) Start() (string, error) {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if ep.closed || ep.listener != nil {
		return "", fmt.Errorf("egress proxy already started or closed")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("egress proxy listen: %w", err)
	}
	srv := &http.Server{
		Handler:           ep,
		ReadHeaderTimeout: 10 * time.Second,
	}
	ep.listener = ln
	ep.server = srv
	if ep.transport == nil {
		ep.transport = &http.Transport{DialContext: ep.safeDialContext}
	}

	go func() {
		_ = srv.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

// Close shuts down the egress proxy and tears down all active hijacked CONNECT tunnels.
func (ep *EgressProxy) Close() error {
	ep.mu.Lock()
	ep.closed = true
	srv := ep.server
	tr := ep.transport
	active := make([]net.Conn, 0, len(ep.conns))
	for c := range ep.conns {
		active = append(active, c)
	}
	ep.mu.Unlock()

	for _, c := range active {
		_ = c.Close()
	}
	var err error
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = srv.Shutdown(ctx)
		if err != nil {
			_ = srv.Close()
		}
	}
	if tr != nil {
		tr.CloseIdleConnections()
	}
	ep.wg.Wait()
	return err
}

// Commit the pair and register both copies before Close can take a snapshot.
// A handler between Hijack and registration owns both connections itself.
func (ep *EgressProxy) registerTunnel(client, target net.Conn) bool {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if ep.closed {
		return false
	}
	if ep.conns == nil {
		ep.conns = make(map[net.Conn]struct{})
	}
	ep.conns[client] = struct{}{}
	ep.conns[target] = struct{}{}
	ep.wg.Add(2)
	return true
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
	clientConn, buffered, err := hj.Hijack()
	if err != nil {
		_ = targetConn.Close()
		return
	}

	if !ep.registerTunnel(clientConn, targetConn) {
		_ = clientConn.Close()
		_ = targetConn.Close()
		return
	}
	closeBoth := sync.OnceFunc(func() {
		_ = clientConn.Close()
		_ = targetConn.Close()
		ep.mu.Lock()
		delete(ep.conns, clientConn)
		delete(ep.conns, targetConn)
		ep.mu.Unlock()
	})
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		closeBoth()
		ep.wg.Done()
		ep.wg.Done()
		return
	}
	relay := func(dst io.Writer, src io.Reader) {
		defer ep.wg.Done()
		defer closeBoth()
		_, _ = io.Copy(dst, src)
	}
	// Hijack can return a reader with application bytes already in its buffer.
	go relay(targetConn, buffered.Reader)
	go relay(clientConn, targetConn)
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
	if ep.closed {
		ep.mu.Unlock()
		http.Error(w, "fencectl egress proxy: closed", http.StatusServiceUnavailable)
		return
	}
	tr := ep.transport
	if tr == nil {
		tr = &http.Transport{DialContext: ep.safeDialContext}
		ep.transport = tr
	}
	ep.mu.Unlock()

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		w.Header().Set("X-Fencectl-Blocked", "egress-dial-blocked")
		message := "upstream request failed"
		if errors.Is(err, errPrivateAddress) {
			message = errPrivateAddress.Error()
		}
		http.Error(w, "fencectl egress proxy: "+message, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if ep.SecretBroker != nil && ep.SecretBroker.Count() > 0 {
		const maxBrokerRespBytes = 16 * 1024 * 1024
		for _, encoding := range resp.Header.Values("Content-Encoding") {
			if encoding != "" && !strings.EqualFold(strings.TrimSpace(encoding), "identity") {
				http.Error(w, "fencectl egress proxy: unsupported response encoding", http.StatusBadGateway)
				return
			}
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBrokerRespBytes+1))
		if len(body) > maxBrokerRespBytes {
			http.Error(w, "fencectl egress proxy: response exceeds broker limit", http.StatusBadGateway)
			return
		}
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
	if len(ips) == 0 {
		return nil, errors.New("no addresses for target host")
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	for _, ipAddr := range ips {
		ip := ipAddr.IP
		if !ep.AllowPrivate && isDisallowedEgressIP(ip) {
			return nil, errPrivateAddress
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
