package supplychain

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRegistryRefusesInconclusiveAgeData(t *testing.T) {
	for _, ecosystem := range []string{"npm", "pypi"} {
		t.Run(ecosystem, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch strings.TrimSuffix(r.URL.Path, "/json") {
				case "/unavailable":
					w.WriteHeader(http.StatusServiceUnavailable)
				case "/undecodable":
					io.WriteString(w, "[")
				case "/unknown":
					io.WriteString(w, `{"time":{"created":"?"},"releases":{"1":[{},{"upload_time_iso_8601":"?"}]}}`)
				case "/ambiguous":
					io.WriteString(w, `{"time":{"created":"2001-02-03T12:14:16Z"},"releases":{"1":[{"upload_time_iso_8601":"2001-02-03T12:14:16Z"}]}} {}`)
				case "/redirect":
					http.Redirect(w, r, "/old", http.StatusTemporaryRedirect)
				case "/old":
					io.WriteString(w, `{"time":{"created":"2001-02-03T12:14:16Z"},"releases":{"1":[{"upload_time_iso_8601":"2001-02-03T12:14:16Z"}]}}`)
				default:
					io.WriteString(w, `{}`)
				}
			}))
			defer srv.Close()
			v := RegistryVerifier{NPMBaseURL: srv.URL, PyPIBaseURL: srv.URL}
			for _, name := range []string{"unavailable", "undecodable", "unknown", "missing", "ambiguous", "redirect"} {
				if f, err := v.VerifyPackage(context.Background(), ecosystem, name); err == nil || f != nil {
					t.Errorf("expected incomplete verification for %q", name)
				}
			}
			if f, err := v.VerifyPackage(context.Background(), ecosystem, "old"); err != nil || f != nil {
				t.Fatalf("known date %v %v", f, err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if _, err := v.VerifyPackage(ctx, ecosystem, "old"); err == nil {
				t.Error("ignored cancellation")
			}
			v.NPMBaseURL = "http://["
			v.PyPIBaseURL = v.NPMBaseURL
			if _, err := v.VerifyPackage(context.Background(), ecosystem, "old"); err == nil {
				t.Error("invalid endpoint accepted")
			}
		})
	}
}

func TestRegistryReceivesOnlyPublicPackageNames(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/@docs/format", "/demo_tool/json":
			fmt.Fprint(w, `{"time":{"created":"2002-01-02T00:00:00Z"},"releases":{"1":[{"upload_time_iso_8601":"2002-01-02T00:00:00Z"}]}}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	v := &RegistryVerifier{Client: srv.Client(), NPMBaseURL: srv.URL, PyPIBaseURL: srv.URL}
	for _, pkg := range []string{"", "../local", "./package", "a b", "--option", "https://example.invalid/pkg?key=privateMarker", "git+https://example.invalid/test", "#label", "name@1", "name==2"} {
		for _, eco := range []string{"npm", "pypi"} {
			_, err := v.VerifyPackage(context.Background(), eco, pkg)
			if err == nil || strings.Contains(err.Error(), "privateMarker") {
				t.Error("expected safe invalid-name error")
			}
		}
	}
	if requests.Load() != 0 {
		t.Errorf("sent %d invalid requests", requests.Load())
	}
	for eco, pkg := range map[string]string{"npm": "@docs/format", "python": "demo_tool"} {
		if f, err := v.VerifyPackage(context.Background(), eco, pkg); err != nil || f != nil {
			t.Errorf("valid %s name: %v %v", eco, f, err)
		}
	}
	if _, err := v.VerifyPackage(context.Background(), "cargo", "demo"); err == nil {
		t.Fatal("unknown registry accepted")
	}
	for _, target := range []string{"http://user:privateMarker@example.invalid/pkg", "https://example.invalid/pkg?pin=privateMarker"} {
		f := InspectInstallCommand("npm", []string{"install", target})
		if len(f) != 1 || strings.Contains(fmt.Sprint(f), "privateMarker") {
			t.Error("direct URL diagnosis must not echo connection details")
		}
	}
}
