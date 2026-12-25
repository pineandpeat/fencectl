package sandbox

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/secretbroker"
)

func TestEgressProxySecretBrokerInjectsScrubsAndBlocksCrossDomain(t *testing.T) {
	realSecret := "ghp_BrokerLiveTestSecret9876543210abcd"
	var seenAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("X-Debug-Echo", seenAuth)
		_, _ = io.WriteString(w, "upstream saw: "+seenAuth)
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	sess, err := secretbroker.NewSession([]secretbroker.Entry{{
		Name:         "github",
		EnvVar:       "GITHUB_TOKEN",
		AllowedHosts: []string{"127.0.0.1"},
		Value:        realSecret,
	}})
	if err != nil {
		t.Fatal(err)
	}
	placeholder := sess.EnvOverrides()["GITHUB_TOKEN"]

	ep := &EgressProxy{
		AllowedHosts: []string{"127.0.0.1", "localhost"},
		AllowPrivate: true,
		SecretBroker: sess,
	}
	addr, err := ep.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close()

	// 1. Direct broker gateway route to bound host 127.0.0.1 swaps placeholder -> realSecret and scrubs echo.
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/http/"+u.Host+"/api", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+placeholder)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("broker gateway request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", resp.StatusCode, string(body))
	}
	if seenAuth != "Bearer "+realSecret {
		t.Fatalf("expected upstream to receive real secret, got %q", seenAuth)
	}
	if strings.Contains(string(body), realSecret) || !strings.Contains(string(body), "[REDACTED:broker:github]") {
		t.Fatalf("expected echoed secret scrubbed from response body, got %q", string(body))
	}
	if strings.Contains(resp.Header.Get("X-Debug-Echo"), realSecret) {
		t.Fatalf("expected echoed secret scrubbed from response header, got %q", resp.Header.Get("X-Debug-Echo"))
	}

	// 2. Sending the same placeholder to an UNBOUND host (localhost, even though allowlisted in proxy!) MUST fail closed (403).
	evilReq, err := http.NewRequest(http.MethodGet, "http://"+addr+"/http/localhost:"+u.Port()+"/steal", nil)
	if err != nil {
		t.Fatal(err)
	}
	evilReq.Header.Set("Authorization", "Bearer "+placeholder)
	evilResp, err := http.DefaultClient.Do(evilReq)
	if err != nil {
		t.Fatalf("cross-domain test request failed: %v", err)
	}
	_ = evilResp.Body.Close()
	if evilResp.StatusCode != http.StatusForbidden || evilResp.Header.Get("X-Fencectl-Blocked") != "secret-broker-host-mismatch" {
		t.Fatalf("expected 403 secret-broker-host-mismatch, got status=%d header=%q", evilResp.StatusCode, evilResp.Header.Get("X-Fencectl-Blocked"))
	}

	// 3. buildSandboxEnv strips host real GITHUB_TOKEN and injects placeholder + FENCECTL_BROKER_URL.
	env := buildSandboxEnv([]string{"PATH=/usr/bin", "GITHUB_TOKEN=" + realSecret}, Options{
		EgressProxyAddr: addr,
		SecretBroker:    sess,
	}, "")
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, realSecret) {
		t.Fatalf("real secret leaked into sandbox child env!")
	}
	if !strings.Contains(joined, "GITHUB_TOKEN="+placeholder) || !strings.Contains(joined, "FENCECTL_BROKER_URL=http://"+addr) {
		t.Fatalf("expected placeholder and FENCECTL_BROKER_URL in env, got:\n%s", joined)
	}
}
