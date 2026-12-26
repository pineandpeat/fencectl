package sandbox

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pineandpeat/fencectl/internal/secretbroker"
)

// Use an actual HTTP CONNECT handshake to a local echo service. The proxy
// must be able to stop a tunnel even while its peers are both idle.
func TestConnectEchoAndShutdown(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	finished := make(chan error, 1)
	go func() {
		conn, err := echo.Accept()
		if err == nil {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			_, err = io.Copy(conn, conn)
		}
		finished <- err
	}()
	ep := &EgressProxy{AllowedHosts: []string{"127.0.0.1"}, AllowPrivate: true}
	addr, err := ep.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	host := echo.Addr().String()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("handshake %v %v", resp, err)
	}
	defer resp.Body.Close()
	if _, err := io.WriteString(conn, "hello\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := r.ReadString('\n'); err != nil || line != "hello\n" {
		t.Fatalf("echo %q %v", line, err)
	}
	if err := ep.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadByte(); err == nil {
		t.Fatal("tunnel still active")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("proxy did not close connection")
	}
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream still open")
	}
	ep.mu.Lock()
	active := len(ep.conns)
	ep.mu.Unlock()
	if active != 0 {
		t.Fatalf("%d connections retained after close", active)
	}
}

func TestProxyHostChecksAndMalformedRoutes(t *testing.T) {
	ep := &EgressProxy{AllowedHosts: []string{"", "127.0.0.1", "*.example.invalid"}}
	if !ep.IsHostAllowed("build.EXAMPLE.invalid:8443") || ep.IsHostAllowed("example.invalid") || ep.IsHostAllowed("a b") || ep.IsHostAllowed("") || !isDisallowedEgressIP(nil) {
		t.Fatal("unexpected host decision")
	}
	for _, tc := range []struct {
		host   string
		status int
		cause  string
	}{
		{"bad:host:port", 400, ""}, {"elsewhere.invalid", 403, "egress-host-denied"}, {"127.0.0.1:443", 403, "egress-dial-blocked"},
	} {
		req := httptest.NewRequest(http.MethodConnect, "example.invalid:443", nil)
		req.Host = tc.host
		w := httptest.NewRecorder()
		ep.ServeHTTP(w, req)
		if w.Code != tc.status || w.Header().Get("X-Fencectl-Blocked") != tc.cause {
			t.Errorf("%s status %d header %v", tc.host, w.Code, w.Header())
		}
	}
	for _, tc := range []struct {
		path   string
		status int
	}{{"/https//", 400}, {"/https/elsewhere.invalid", 403}, {"/", 403}} {
		w := httptest.NewRecorder()
		ep.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if w.Code != tc.status {
			t.Errorf("%q status %d", tc.path, w.Code)
		}
	}
	if _, err := ep.safeDialContext(context.Background(), "tcp", "no-port"); err == nil {
		t.Fatal("accepted invalid address")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	target := strings.TrimPrefix(server.URL, "http://")
	ep.AllowPrivate = true
	w := httptest.NewRecorder()
	ep.ServeHTTP(w, httptest.NewRequest(http.MethodConnect, target, nil))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected unsupported hijack %d", w.Code)
	}
	server.Close()
	if c, err := ep.safeDialContext(context.Background(), "tcp", target); err == nil {
		c.Close()
		t.Fatal("closed address connected")
	}
}

func TestBrokerNeverReturnsPartialOrUnsupportedResponses(t *testing.T) {
	sess, err := secretbroker.NewSession([]secretbroker.Entry{{Name: "lab", EnvVar: "LAB", AllowedHosts: []string{"127.0.0.1"}, Value: "fixture_value"}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Marker", "not-a-result")
		switch r.URL.Path {
		case "/short":
			w.Header().Set("Content-Length", "128")
			io.WriteString(w, "short")
		case "/opaque":
			w.Header().Set("Content-Encoding", "br")
			io.WriteString(w, "opaque fixture")
		case "/large":
			chunk := strings.Repeat("x", 64<<10)
			for i := 0; i < 257; i++ {
				if _, err := io.WriteString(w, chunk); err != nil {
					return
				}
			}
		default:
			io.WriteString(w, "ok")
		}
	}))
	defer server.Close()
	ep := &EgressProxy{AllowPrivate: true, AllowedHosts: []string{"127.0.0.1"}, SecretBroker: sess}
	defer ep.Close()
	for _, suffix := range []string{"/short", "/opaque", "/large"} {
		w := httptest.NewRecorder()
		ep.ServeHTTP(w, httptest.NewRequest("GET", server.URL+suffix, nil))
		if w.Code != http.StatusBadGateway || w.Header().Get("X-Marker") != "" || w.Body.Len() > 512 {
			t.Errorf("%s forwarded invalid response status=%d bytes=%d", suffix, w.Code, w.Body.Len())
		}
	}
}

func TestRejectRepeatedProxyStart(t *testing.T) {
	ep := &EgressProxy{}
	addr, err := ep.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close()
	original := ep.listener
	defer original.Close()
	if _, err := ep.Start(); err == nil {
		t.Error("started a second listener")
	}
	if ep.listener.Addr().String() != addr {
		t.Error("lost existing listener")
	}
}

func TestConnectTLSClientAndClosedLifecycle(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "tls "+r.URL.Path)
	}))
	defer origin.Close()
	ep := &EgressProxy{AllowedHosts: []string{"127.0.0.1"}, AllowPrivate: true}
	addr, err := ep.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close()
	tr := origin.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: addr})
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := cli.Get(origin.URL + "/ready")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || string(body) != "tls /ready" {
		t.Fatalf("%s %q %v", resp.Status, body, err)
	}
	if err := ep.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ep.Start(); err == nil {
		t.Fatal("unexpected restart")
	}
	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	if ep.registerTunnel(c, d) {
		t.Fatal("registered after close")
	}
	w := httptest.NewRecorder()
	ep.ServeHTTP(w, httptest.NewRequest("GET", origin.URL, nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("closed status %d", w.Code)
	}
}
