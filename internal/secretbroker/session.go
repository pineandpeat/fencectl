package secretbroker

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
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
	scrubber *strings.Replacer
}

// NewSession allocates fresh cryptographic placeholders for the given vault entries.
func NewSession(entries []Entry) (*Session, error) {
	s := &Session{bindings: make([]binding, 0, len(entries))}
	seen := make(map[string]bool, len(entries))
	type replacement struct{ value, marker string }
	var replacements []replacement
	for _, e := range entries {
		key := strings.ToUpper(strings.TrimSpace(e.EnvVar))
		if key == "" || e.Value == "" {
			return nil, fmt.Errorf("missing broker environment name or value")
		}
		if seen[key] {
			return nil, fmt.Errorf("multiple selected secrets use the same environment variable %q", e.EnvVar)
		}
		seen[key] = true
		marker := "[REDACTED:broker:" + e.Name + "]"
		replacements = append(replacements, replacement{e.Value, marker})
		if encoded := url.QueryEscape(e.Value); encoded != e.Value {
			replacements = append(replacements, replacement{encoded, marker})
		}
		e.AllowedHosts = append([]string(nil), e.AllowedHosts...)
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("generate secret placeholder: %w", err)
		}
		s.bindings = append(s.bindings, binding{
			entry:       e,
			placeholder: PlaceholderPrefix + hex.EncodeToString(buf),
		})
	}
	// Match longer values first so a shared prefix cannot leave a suffix in output.
	sort.SliceStable(replacements, func(i, j int) bool { return len(replacements[i].value) > len(replacements[j].value) })
	var pairs []string
	for _, r := range replacements {
		pairs = append(pairs, r.value, r.marker)
	}
	if len(pairs) > 0 {
		s.scrubber = strings.NewReplacer(pairs...)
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

	// Validate all bindings on copies before publishing any plaintext changes.
	headers := req.Header.Clone()
	for _, vals := range headers {
		for i, v := range vals {
			replaced, count, err := s.replaceForHost(v, normHost, false)
			if err != nil {
				return 0, err
			}
			if count > 0 {
				vals[i] = replaced
				injected += count
			}
		}
	}

	if req.URL != nil && req.URL.RawQuery != "" {
		replaced, count, err := s.replaceForHost(req.URL.RawQuery, normHost, true)
		if err != nil {
			return 0, err
		}
		if count > 0 {
			req.URL.RawQuery = replaced
			injected += count
		}
	}

	req.Header = headers
	return injected, nil
}

func (s *Session) replaceForHost(input, normHost string, query bool) (string, int, error) {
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
		value := b.entry.Value
		if query {
			value = url.QueryEscape(value)
		}
		out = strings.ReplaceAll(out, b.placeholder, value)
		count++
	}
	return out, count, nil
}

// ScrubBytes removes literal values and the query encoding used during injection.
// Arbitrary transformations by an upstream server cannot be recognized.
func (s *Session) ScrubBytes(body []byte) []byte {
	if s == nil || s.scrubber == nil || len(body) == 0 {
		return body
	}
	return []byte(s.scrubber.Replace(string(body)))
}

func (s *Session) ScrubString(val string) string {
	if s == nil || s.scrubber == nil || val == "" {
		return val
	}
	return s.scrubber.Replace(val)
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
