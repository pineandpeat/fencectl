package sandbox

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// EgressProxy is a lightweight loopback HTTP/HTTPS CONNECT proxy that enforces a strict
// domain allowlist with anti-SSRF IP validation (blocking DNS rebinding to loopback,
// RFC1918 private ranges, and cloud instance metadata IPs).
type EgressProxy struct {
	AllowedHosts []string
	AllowPrivate bool // false by default; only set true in unit tests talking to httptest on 127.0.0.1

	mu       sync.Mutex
	listener net.Listener
	server   *http.Server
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
	ep.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

// Close shuts down the egress proxy cleanly.
func (ep *EgressProxy) Close() error {
	ep.mu.Lock()
	srv := ep.server
	ep.mu.Unlock()
	if srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return srv.Shutdown(ctx)
}

// IsHostAllowed checks whether host matches at least one entry in AllowedHosts.
// Supports exact matches ("api.github.com") and wildcard subdomains ("*.npmjs.org").
func (ep *EgressProxy) IsHostAllowed(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	if bare, _, err := net.SplitHostPort(h); err == nil {
		h = bare
	}
	h = strings.Trim(h, "[]")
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

	go func() {
		defer targetConn.Close()
		defer clientConn.Close()
		_, _ = io.Copy(targetConn, clientConn)
	}()
	go func() {
		defer clientConn.Close()
		defer targetConn.Close()
		_, _ = io.Copy(clientConn, targetConn)
	}()
}

func (ep *EgressProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Hostname()
	if host == "" {
		host = r.Host
	}
	if !ep.IsHostAllowed(host) {
		w.Header().Set("X-Fencectl-Blocked", "egress-host-denied")
		http.Error(w, fmt.Sprintf("fencectl egress proxy: host %q is not in --allow-host allowlist", host), http.StatusForbidden)
		return
	}

	tr := &http.Transport{
		DialContext: ep.safeDialContext,
	}
	defer tr.CloseIdleConnections()

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		w.Header().Set("X-Fencectl-Blocked", "egress-dial-blocked")
		http.Error(w, fmt.Sprintf("fencectl egress proxy: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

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
