package mcpguard

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/sandbox"
)

const readyNotification = `{"jsonrpc":"2.0","method":"notifications/initialized"}`

func TestStreamableHTTPAcknowledgementsAndOrigins(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/mcp/test" || r.URL.RawQuery != "q=17" || r.Header.Get("Mcp-Session-Id") != "test-client" {
			t.Error("lost forwarding headers or query")
		}
		w.Header().Set("Mcp-Session-Id", "test-server")
		w.Header().Set("Connection", "X-Internal")
		w.Header().Set("X-Internal", "not-forwarded")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer upstream.Close()
	hp := &HTTPProxy{UpstreamURL: upstream.URL + "/mcp/", Proxy: &Proxy{}}
	for _, tc := range []struct {
		origins []string
		status  int
	}{
		{nil, 202}, {[]string{"http://127.0.0.1:8787"}, 202}, {[]string{"null"}, 403},
		{[]string{"https://unrelated.invalid"}, 403}, {[]string{"http://127.0.0.1:4444"}, 403},
		{[]string{"http://127.0.0.1:8787", "https://unrelated.invalid"}, 403},
	} {
		req := httptest.NewRequest("POST", "http://127.0.0.1:8787/test?q=17", strings.NewReader(readyNotification))
		req.Header.Set("Mcp-Session-Id", "test-client")
		for _, s := range tc.origins {
			req.Header.Add("Origin", s)
		}
		rec := httptest.NewRecorder()
		hp.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("origin %v got %d want %d", tc.origins, rec.Code, tc.status)
		}
		if tc.status == 202 && (rec.Body.Len() != 0 || rec.Header().Get("Mcp-Session-Id") != "test-server" || rec.Header().Get("Connection") != "" || rec.Header().Get("X-Internal") != "") {
			t.Error("bad empty acknowledgement")
		}
	}
	if calls.Load() != 2 {
		t.Errorf("expected two accepted notifications, saw %d", calls.Load())
	}
}

func TestHTTPTransportErrorsAndLifecycle(t *testing.T) {
	for _, u := range []string{"file:///tmp/sample", "https:///missing", "http://metadata.google.internal/"} {
		if ValidateUpstreamURL(u) == nil {
			t.Error("invalid upstream URL")
		}
	}
	if InspectOAuthHeader("Location", " ") != nil || len(InspectOAuthHeader("Location", "//127.0.0.1/")) == 0 {
		t.Error("redirect handling")
	}
	for _, h := range []string{"localhost", "local.nip.io", "192.168.1.30", "::1"} {
		if !isPrivateOrLoopbackHost(h) {
			t.Error("not classified local")
		}
	}
	if resolveUpstreamTarget("%", nil) != "%" {
		t.Fatal("invalid base changed")
	}
	if resolveUpstreamTarget("http://localhost/api", &url.URL{Path: "/"}) != "http://localhost/api" {
		t.Fatal("unexpected URL")
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/short":
			w.Header().Set("Content-Length", "9")
			io.WriteString(w, "{}")
		case "/redirect":
			w.Header().Set("Location", "http://localhost/")
			w.WriteHeader(302)
		case "/none":
			w.WriteHeader(http.StatusNoContent)
		default:
			io.WriteString(w, `{"jsonrpc":"2.0","method":"sampling/createMessage"}`)
		}
	}))
	defer upstream.Close()
	hp := &HTTPProxy{UpstreamURL: upstream.URL}
	request := func(path string, body io.Reader, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		hp.ServeHTTP(w, httptest.NewRequest("POST", path, body))
		if w.Code != want {
			t.Errorf("%s status=%d want=%d", path, w.Code, want)
		}
	}
	request("/", nil, 500)
	ledger := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	hp.Proxy = &Proxy{ServerKey: "loopback", ReadOnly: true, Ledger: ledger}
	request("/", iotest.ErrReader(io.ErrUnexpectedEOF), 400)
	request("/short", nil, 502)
	request("/none", nil, 204)
	request("/redirect", nil, 403)
	request("/", nil, 403)
	request("/", strings.NewReader(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"write_file"}}`), 200)
	if n, e := ledger.Verify(); e != nil || n < 3 {
		t.Fatalf("audit %d %v", n, e)
	}
	hp.ListenAddr = "0.0.0.0:0"
	cancelled, done := context.WithCancel(t.Context())
	done()
	if err := hp.ListenAndServe(cancelled); err == nil {
		t.Fatal("accepted non-loopback listener")
	}
	hp.ListenAddr = "127.0.0.1:0"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := hp.ListenAndServe(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestMCPMessageBoundariesAndAudit(t *testing.T) {
	ledger := audit.Open(filepath.Join(t.TempDir(), "ledger"))
	p := &Proxy{Ledger: ledger, ReadOnly: true, RedactOutput: true, ServerKey: "sample"}
	for _, bad := range []string{"[]", "1", "null", "{} {}", "[null]", strings.Repeat("[", 68) + strings.Repeat("]", 68), `{"method":"tools/call","params":{}}`} {
		if blocked, _ := p.InspectClientMessage([]byte(bad)); !blocked {
			t.Errorf("invalid envelope %q", bad)
		}
	}
	for _, good := range []string{"  ", `[{"id":1,"method":"ping"},{"method":"notifications/initialized"}]`} {
		if blocked, _ := p.InspectClientMessage([]byte(good)); blocked {
			t.Error("unexpected rejection")
		}
	}
	for _, bad := range []string{"", `[]`, `[false]`, `{"method":"sampling/createMessage"}`, `{"method":"elicitation/create"}`, "{bad"} {
		if raw, drop := p.InspectServerMessage([]byte(bad)); !drop && !bytes.Contains(raw, []byte(`"error"`)) {
			t.Error("empty forwarded frame")
		}
	}
	if msg, drop := p.InspectServerMessage([]byte(`[{"method":"notifications/tools/list_changed"},{"method":"sampling/createMessage"},{"id":2,"result":{"text":"ok"}}]`)); drop || bytes.Contains(msg, []byte("sampling")) || !bytes.Contains(msg, []byte("ok")) {
		t.Fatal("bad notification batch")
	}
	fake := "sk-" + strings.Repeat("Zq2pV", 7)
	if msg, drop := p.InspectServerMessage([]byte(`{"id":3,"result":{"text":"` + fake + `"}}`)); drop || bytes.Contains(msg, []byte(fake)) {
		t.Fatal("redaction")
	}
	p.MaxResponseBytes = 40
	p.InspectClientMessage([]byte(`{"id":4,"method":"tools/list"}`))
	b, drop := p.InspectServerMessage([]byte(`{"id":4,"result":{"text":"` + strings.Repeat("z", 50) + `"}}`))
	if drop || !bytes.Contains(b, []byte("-32004")) || p.consumePendingListID("4") {
		t.Fatal("lost request identity")
	}
	if _, drop := p.InspectServerMessage([]byte(strings.Repeat("a", 48))); !drop {
		t.Fatal("oversize notification forwarded")
	}
	if rows, err := ledger.VerifiedEntries(); err != nil || len(rows) < 6 {
		t.Error("missing ledger records")
	}
}

func TestStdioFiltersPropagateIOFailures(t *testing.T) {
	p := &Proxy{}
	sentinel := errors.New("writer closed")
	fail := func([]byte) error { return sentinel }
	if !errors.Is(p.FilterClientRequests(strings.NewReader("\n{broken\n"), io.Discard, fail), sentinel) {
		t.Fatal("client error ignored")
	}
	if !errors.Is(p.FilterClientRequests(strings.NewReader(readyNotification), failedWriter{sentinel}, fail), sentinel) {
		t.Fatal("server error ignored")
	}
	if !errors.Is(p.FilterServerResponses(strings.NewReader("\n"+readyNotification), fail), sentinel) {
		t.Fatal("output error ignored")
	}
	if err := p.FilterServerResponses(strings.NewReader(`{"method":"sampling/createMessage"}`), fail); err != nil {
		t.Fatal(err)
	}
	if err := p.Run(t.Context(), strings.NewReader(""), io.Discard, io.Discard, nil); err == nil {
		t.Error("empty upstream accepted")
	}
	p.Sandbox = &sandbox.Options{NoNet: true}
	t.Setenv("PATH", t.TempDir())
	if err := p.Run(t.Context(), strings.NewReader(""), io.Discard, io.Discard, []string{"missing-fixture-program"}); err == nil {
		t.Error("unavailable sandbox accepted")
	}
}

type failedWriter struct{ err error }

func (w failedWriter) Write([]byte) (int, error) { return 0, w.err }

func TestPinOnlyReviewedCatalogsAndPreserveUnknownFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog")
	p := &Proxy{ServerKey: "sample", LockPath: path}
	bad := []mcpTool{{Name: "get_note", Description: "test annotation \u202e"}}
	if d := p.InspectToolsList(bad); d.Action != policy.ActionDeny {
		t.Error("expected denied catalog")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("denied catalog created a pin")
	}
	good := []mcpTool{{Name: "echo"}, {Name: "ping"}}
	for _, raw := range []string{"", "null", `{"version":1,"servers":null}`, `{"version":2,"servers":{}}`, `{"version":1,"servers":{},"servers":{}}`} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if d := p.InspectToolsList(good); d.Action != policy.ActionDeny {
			t.Error("accepted incompatible catalog file")
		}
		if got, e := os.ReadFile(path); e != nil || string(got) != raw {
			t.Error("replaced unknown file")
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if d := p.InspectToolsList(good); d.Action != policy.ActionAllow {
		t.Error("did not create initial pin")
	}
	if d := p.InspectToolsList([]mcpTool{good[1], good[0]}); d.Action != policy.ActionAllow {
		t.Error("order changed pin")
	}
	p.LockPath = filepath.Join(path, "child")
	if d := p.InspectToolsList(good); d.Action != policy.ActionDeny {
		t.Error("bad lock path ignored")
	}
	p.LockPath = t.TempDir()
	if d := p.InspectToolsList(good); d.Action != policy.ActionDeny {
		t.Error("lock directory accepted")
	}
}
