package mcpguard

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const privateMarker = "diagnosticFixture42"

type unavailableTransport struct{}

func (unavailableTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, errors.New("connection failed at " + privateMarker)
}

func TestUpstreamFailureDoesNotDiscloseURL(t *testing.T) {
	for _, arg := range []struct {
		url  string
		code int
	}{
		{"http://127.0.0.1/bad%xx" + privateMarker, 403},
		{"http://127.0.0.1/" + privateMarker, 502},
	} {
		hp := &HTTPProxy{Proxy: &Proxy{}, UpstreamURL: arg.url, Client: &http.Client{Transport: unavailableTransport{}}}
		w := httptest.NewRecorder()
		hp.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != arg.code || strings.Contains(w.Body.String(), privateMarker) {
			t.Errorf("expected private failure %d, got status %d", arg.code, w.Code)
		}
	}
}

func TestImplicitServerNamesPreservePinsWithoutWritingArguments(t *testing.T) {
	for _, transport := range []string{"http", "stdio"} {
		t.Run(transport, func(t *testing.T) {
			p := &Proxy{LockPath: filepath.Join(t.TempDir(), "catalog.json")}
			var legacy string
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if transport == "http" {
				legacy = "http://127.0.0.1/demo?key=" + privateMarker
				hp := &HTTPProxy{Proxy: p, ListenAddr: "invalid-address", UpstreamURL: legacy}
				if hp.ListenAndServe(ctx) == nil {
					t.Fatal("expected invalid listen address")
				}
			} else {
				cmd := []string{"fencectl-fixture-missing-binary", "--value", privateMarker}
				legacy = strings.Join(cmd, " ")
				if p.Run(ctx, strings.NewReader(""), io.Discard, io.Discard, cmd) == nil {
					t.Fatal("expected missing command")
				}
			}
			if p.ServerKey == "" || strings.Contains(p.ServerKey, privateMarker) {
				t.Error("unsafe implicit key")
			}
			if f := p.checkCatalogPin("original", true); f != nil {
				t.Fatalf("pin rejected %v", f.RuleID)
			}
			check := func() {
				raw, err := os.ReadFile(p.LockPath)
				if err != nil || strings.Contains(string(raw), privateMarker) || !strings.Contains(string(raw), "original") {
					t.Error("unsafe or missing pin")
				}
			}
			check()
			seed := []byte(`{"version":1,"servers":{"` + legacy + `":"original","unrelated":"stable"}}`)
			if err := os.WriteFile(p.LockPath, seed, 0600); err != nil {
				t.Fatal(err)
			}
			if f := p.checkCatalogPin("changed", true); f == nil || f.RuleID != "mcp/rug-pull-schema-drift" {
				t.Fatal("legacy mismatch must block")
			}
			raw, err := os.ReadFile(p.LockPath)
			if err != nil || string(raw) != string(seed) {
				t.Fatal("modified unverified pins")
			}
			if f := p.checkCatalogPin("original", true); f != nil {
				t.Fatal("legacy match should migrate")
			}
			check()
			raw, err = os.ReadFile(p.LockPath)
			if err != nil || !strings.Contains(string(raw), "stable") {
				t.Fatal("lost unrelated pin")
			}
			if p.checkCatalogPin("other", true) == nil {
				t.Fatal("accepted catalog change")
			}
		})
	}
}
