package sandbox

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestEgressProxyHostAllowlistAndAntiSSRF(t *testing.T) {
	ep := &EgressProxy{AllowedHosts: []string{"api.github.com", "*.npmjs.org"}}

	if !ep.IsHostAllowed("api.github.com") {
		t.Fatal("expected exact host api.github.com allowed")
	}
	if !ep.IsHostAllowed("registry.npmjs.org:443") {
		t.Fatal("expected wildcard host registry.npmjs.org allowed")
	}
	if ep.IsHostAllowed("evil.invalid") {
		t.Fatal("expected evil.invalid denied")
	}
	if ep.IsHostAllowed("npmjs.org") {
		t.Fatal("expected bare apex npmjs.org denied when only *.npmjs.org is listed")
	}

	// Start real loopback proxy + dummy upstream target
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok-from-target")
	}))
	defer target.Close()

	// 1. Proxy with anti-SSRF enabled MUST block 127.0.0.1 even if explicitly listed!
	ssrfProxy := &EgressProxy{AllowedHosts: []string{"127.0.0.1", "api.github.com"}}
	addr, err := ssrfProxy.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ssrfProxy.Close()

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// Denied domain returns 403
	resp, err := client.Get("http://evil.invalid/steal")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed host, got %d", resp.StatusCode)
	}

	// Private/loopback IP blocked by anti-SSRF dialer
	resp, err = client.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK || !strings.Contains(string(bodyBytes), "SSRF blocked") {
		t.Fatalf("expected anti-SSRF block for loopback target, got %d: %s", resp.StatusCode, string(bodyBytes))
	}

	// 2. When AllowPrivate is true (test-only), allowlisted loopback target succeeds
	okProxy := &EgressProxy{AllowedHosts: []string{"127.0.0.1"}, AllowPrivate: true}
	okAddr, err := okProxy.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer okProxy.Close()

	okProxyURL, _ := url.Parse("http://" + okAddr)
	okClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(okProxyURL)}}
	resp, err = okClient.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(b) != "ok-from-target" {
		t.Fatalf("expected allowlisted request to pass, got %d: %q", resp.StatusCode, string(b))
	}
}
