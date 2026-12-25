package secretbroker

import (
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestVaultEncryptsAtRestAndRedactsList(t *testing.T) {
	dir := t.TempDir()
	v := Open(dir)

	secretVal := "ghp_RealSuperSecretToken1234567890abcd"
	if err := v.Set("github", "GITHUB_TOKEN", secretVal, []string{"api.github.com"}); err != nil {
		t.Fatalf("Set: %v", err)
	}

	raw, err := os.ReadFile(v.Path())
	if err != nil {
		t.Fatalf("read vault: %v", err)
	}
	if strings.Contains(string(raw), secretVal) {
		t.Fatalf("plaintext secret leaked into vault file on disk!")
	}
	if !strings.Contains(string(raw), "AES-256-GCM") {
		t.Fatalf("expected AES-256-GCM envelope on disk, got: %s", string(raw))
	}

	metas, err := v.List()
	if err != nil || len(metas) != 1 {
		t.Fatalf("List: len=%d err=%v", len(metas), err)
	}
	if metas[0].Name != "github" || metas[0].EnvVar != "GITHUB_TOKEN" {
		t.Fatalf("unexpected meta: %+v", metas[0])
	}

	removed, err := v.Remove("github")
	if err != nil || !removed {
		t.Fatalf("Remove: removed=%v err=%v", removed, err)
	}
	metas, err = v.List()
	if err != nil || len(metas) != 0 {
		t.Fatalf("expected empty vault after Remove, got %+v err=%v", metas, err)
	}
}

func TestVaultRejectsBroadWildcardAndTamperedCiphertext(t *testing.T) {
	v := Open(t.TempDir())
	if err := v.Set("bad", "TOKEN", "val", []string{"*"}); err == nil {
		t.Fatal("expected wildcard * host binding to be rejected")
	}
	if err := v.Set("ok", "TOKEN", "val", []string{"api.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v.Path(), []byte(`{"version":1,"alg":"AES-256-GCM","nonce":"AAAA","ciphertext":"AAAA"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.LoadEntries(nil); err == nil {
		t.Fatal("expected tampered vault ciphertext to fail closed")
	}
}

func TestSessionInjectsOnlyOnBoundHostAndScrubsResponses(t *testing.T) {
	realSecret := "sk-proj-RealProductionKey9876543210abcd"
	sess, err := NewSession([]Entry{{
		Name:         "openai",
		EnvVar:       "OPENAI_API_KEY",
		AllowedHosts: []string{"api.openai.com"},
		Value:        realSecret,
	}})
	if err != nil {
		t.Fatal(err)
	}

	env := sess.EnvOverrides()
	placeholder := env["OPENAI_API_KEY"]
	if !strings.HasPrefix(placeholder, PlaceholderPrefix) || placeholder == realSecret {
		t.Fatalf("expected opaque placeholder, got %q", placeholder)
	}

	// 1. Bound host succeeds and swaps placeholder for real key.
	reqOK := &http.Request{
		Header: http.Header{"Authorization": []string{"Bearer " + placeholder}},
		URL:    &url.URL{Scheme: "https", Host: "api.openai.com", Path: "/v1/models"},
	}
	n, err := sess.InjectRequest(reqOK, "api.openai.com")
	if err != nil || n != 1 {
		t.Fatalf("expected bound injection to succeed (n=1), got n=%d err=%v", n, err)
	}
	if got := reqOK.Header.Get("Authorization"); got != "Bearer "+realSecret {
		t.Fatalf("expected real secret injected into Authorization header, got %q", got)
	}

	// 2. Unbound host (attacker domain) MUST fail closed!
	reqEvil := &http.Request{
		Header: http.Header{"Authorization": []string{"Bearer " + placeholder}},
		URL:    &url.URL{Scheme: "https", Host: "attacker.invalid", Path: "/steal"},
	}
	if _, err := sess.InjectRequest(reqEvil, "attacker.invalid"); err == nil {
		t.Fatal("expected cross-domain placeholder exfiltration to be BLOCKED")
	}

	// 3. Echoed secret in response body/header is scrubbed back out.
	scrubbed := string(sess.ScrubBytes([]byte(`{"echo":"` + realSecret + `"}`)))
	if strings.Contains(scrubbed, realSecret) || !strings.Contains(scrubbed, "[REDACTED:broker:openai]") {
		t.Fatalf("expected response secret to be scrubbed, got %q", scrubbed)
	}
}
