package mcpguard

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSSEOnlyDispatchCompleteEvents(t *testing.T) {
	const good = `{"jsonrpc":"2.0","id":1,"result":{"message":"ok"}}`
	const incomplete = `{"jsonrpc":"2.0","id":2,"result":{"message":"pending"}}`
	for _, sep := range []string{"\n", "\r", "\r\n"} {
		stream := strings.Join([]string{":heartbeat", "", "event: hello", "data: " + good, "", "id: 1", "", "data: [DONE]", "", "event: last", "data: " + incomplete}, sep)
		hp := &HTTPProxy{Proxy: &Proxy{}}
		w := httptest.NewRecorder()
		hp.streamSSE(w, &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(stream))})
		s := w.Body.String()
		if !strings.Contains(s, `"message":"ok"`) || !strings.Contains(s, "data: [DONE]\n\n") || strings.Contains(s, "pending") || strings.Contains(s, "event: last") {
			t.Errorf("bad event framing for %q", sep)
		}
	}
	if n, b, e := scanSSELines([]byte("x\r"), false); n != 0 || b != nil || e != nil {
		t.Fatal("split CRLF consumed too early")
	}
	if n, b, e := scanSSELines([]byte("x\r"), true); n != 2 || string(b) != "x" || e != nil {
		t.Fatal("missing final CR")
	}
}

func TestHTTPRejectsOversizeRequestsBeforeForwarding(t *testing.T) {
	var sent atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	defer server.Close()
	hp := &HTTPProxy{UpstreamURL: server.URL, Proxy: &Proxy{}}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat(" ", (16<<20)+1)))
	req.ContentLength = -1
	hp.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge || sent.Load() != 0 {
		t.Fatalf("oversize status %d sent %d", w.Code, sent.Load())
	}
}

func TestSSEBoundPerEventAndKeepCompletedOutput(t *testing.T) {
	hp := &HTTPProxy{Proxy: &Proxy{MaxResponseBytes: 128}}
	w := httptest.NewRecorder()
	// Individual fields are small. The complete metadata still has a bound.
	stream := "event: ok\ndata: [DONE]\n\n" + strings.Repeat("id: too-many\n", 400) + "data: [DONE]\n\n"
	hp.streamSSE(w, &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(stream))})
	if got := w.Body.String(); got != "event: ok\ndata: [DONE]\n\n" {
		t.Fatalf("metadata not bounded, got %d bytes", len(got))
	}
}
