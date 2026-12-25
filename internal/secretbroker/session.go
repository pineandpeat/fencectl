package secretbroker

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
)

const PlaceholderPrefix = "fencectl_secret_"

type binding struct {
	entry       Entry
	placeholder string
}

// Session holds ephemeral opaque placeholder tokens for a single sandboxed execution.
// Child processes receive ONLY the opaque placeholders in their environment; real secret
// values stay exclusively inside the parent fencectl EgressProxy process and are swapped
// only for outbound requests targeting each secret's bound AllowedHosts.
type Session struct {
	bindings []binding
}

// NewSession allocates fresh cryptographic placeholders for the given vault entries.
func NewSession(entries []Entry) (*Session, error) {
	s := &Session{bindings: make([]binding, 0, len(entries))}
	for _, e := range entries {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("generate secret placeholder: %w", err)
		}
		s.bindings = append(s.bindings, binding{
			entry:       e,
			placeholder: PlaceholderPrefix + hex.EncodeToString(buf),
		})
	}
	return s, nil
}

// Count returns the number of brokered secrets in this session.
func (s *Session) Count() int {
	if s == nil {
		return 0
	}
	return len(s.bindings)
}

// EnvOverrides returns the map of ENV_VAR -> opaque placeholder to inject into the sandboxed child.
func (s *Session) EnvOverrides() map[string]string {
	if s == nil {
		return nil
	}
	out := make(map[string]string, len(s.bindings))
	for _, b := range s.bindings {
		out[b.entry.EnvVar] = b.placeholder
	}
	return out
}

// AllowedHosts returns the deduplicated union of all bound destination domains across secrets.
func (s *Session) AllowedHosts() []string {
	if s == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, b := range s.bindings {
		for _, h := range b.entry.AllowedHosts {
			if !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	sort.Strings(out)
	return out
}

// InjectRequest inspects outbound HTTP headers and query parameters for session placeholders.
//   - If a placeholder is bound to targetHost, it is transparently replaced with the real secret.
//   - If a placeholder is sent toward ANY host NOT in its AllowedHosts, InjectRequest returns an
//     error so the proxy blocks the cross-domain credential exfiltration attempt (fail-closed).
func (s *Session) InjectRequest(req *http.Request, targetHost string) (int, error) {
	if s == nil || len(s.bindings) == 0 || req == nil {
		return 0, nil
	}
	normHost := normalizeRuntimeHost(targetHost)
	injected := 0

	for k, vals := range req.Header {
		for i, v := range vals {
			replaced, count, err := s.replaceForHost(v, normHost)
			if err != nil {
				return 0, err
			}
			if count > 0 {
				vals[i] = replaced
				injected += count
			}
		}
		req.Header[k] = vals
	}

	if req.URL != nil && req.URL.RawQuery != "" {
		replaced, count, err := s.replaceForHost(req.URL.RawQuery, normHost)
		if err != nil {
			return 0, err
		}
		if count > 0 {
			req.URL.RawQuery = replaced
			injected += count
		}
	}

	return injected, nil
}

func (s *Session) replaceForHost(input, normHost string) (string, int, error) {
	if !strings.Contains(input, PlaceholderPrefix) {
		return input, 0, nil
	}
	out := input
	count := 0
	for _, b := range s.bindings {
		if !strings.Contains(out, b.placeholder) {
			continue
		}
		if !hostMatchesAny(normHost, b.entry.AllowedHosts) {
			return "", 0, fmt.Errorf("secret broker blocked exfiltration of %q (%s) to unbound host %q (allowed: %s)",
				b.entry.Name, b.entry.EnvVar, normHost, strings.Join(b.entry.AllowedHosts, ", "))
		}
		out = strings.ReplaceAll(out, b.placeholder, b.entry.Value)
		count++
	}
	return out, count, nil
}

// ScrubBytes replaces any echoed real secret values in an upstream response with a safe marker
// so raw credentials never re-enter sandboxed child memory or LLM context.
func (s *Session) ScrubBytes(body []byte) []byte {
	if s == nil || len(s.bindings) == 0 || len(body) == 0 {
		return body
	}
	out := body
	for _, b := range s.bindings {
		if b.entry.Value == "" {
			continue
		}
		needle := []byte(b.entry.Value)
		if bytes.Contains(out, needle) {
			out = bytes.ReplaceAll(out, needle, []byte("[REDACTED:broker:"+b.entry.Name+"]"))
		}
	}
	return out
}

// ScrubString replaces any echoed real secret values in response headers or strings.
func (s *Session) ScrubString(val string) string {
	if s == nil || len(s.bindings) == 0 || val == "" {
		return val
	}
	out := val
	for _, b := range s.bindings {
		if b.entry.Value != "" && strings.Contains(out, b.entry.Value) {
			out = strings.ReplaceAll(out, b.entry.Value, "[REDACTED:broker:"+b.entry.Name+"]")
		}
	}
	return out
}

func normalizeRuntimeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if bare, _, err := net.SplitHostPort(h); err == nil {
		h = bare
	}
	return strings.TrimSuffix(strings.Trim(h, "[]"), ".")
}

func hostMatchesAny(host string, patterns []string) bool {
	if host == "" {
		return false
	}
	for i := 0; i < len(host); i++ {
		if host[i] < 0x20 || host[i] == 0x7f {
			return false
		}
	}
	for _, p := range patterns {
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:]
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		} else if host == p {
			return true
		}
	}
	return false
}
