package secretbroker

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestEmptyBrokerIsInert(t *testing.T) {
	for _, s := range []*Session{nil, {}} {
		if s.Count() != 0 || len(s.AllowedHosts()) != 0 || len(s.EnvOverrides()) != 0 {
			t.Fatal("empty broker changed environment")
		}
		if n, e := s.InjectRequest(nil, ""); e != nil || n != 0 {
			t.Fatal("invalid empty injection")
		}
		if s.ScrubString("sample") != "sample" || string(s.ScrubBytes([]byte("sample"))) != "sample" {
			t.Fatal("empty broker changed data")
		}
	}
	if hostMatchesAny("", []string{""}) {
		t.Fatal("accepted empty host")
	}
}

func TestSessionQueryAndRollback(t *testing.T) {
	entry := Entry{Name: "A", EnvVar: "FIRST", Value: "alpha + beta&label=demo", AllowedHosts: []string{"local.example", "a.example"}}
	other := Entry{Name: "B", EnvVar: "SECOND", Value: "other-sample", AllowedHosts: []string{"a.example"}}
	s, err := NewSession([]Entry{entry, other})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.AllowedHosts(), []string{"a.example", "local.example"}) {
		t.Fatal("wrong broker host union")
	}
	ph := s.EnvOverrides()
	req := &http.Request{URL: &url.URL{RawQuery: "untouched=%2f&service=" + ph["FIRST"]}, Header: http.Header{"X-Test": {ph["FIRST"]}}}
	n, err := s.InjectRequest(req, "LOCAL.example:443")
	if err != nil || n != 2 || req.Header.Get("X-Test") != entry.Value || req.URL.Query().Get("service") != entry.Value || len(req.URL.Query()) != 2 || !strings.HasPrefix(req.URL.RawQuery, "untouched=%2f&") {
		t.Error("broker changed query structure or value")
	}
	for _, value := range []string{entry.Value, url.QueryEscape(entry.Value)} {
		if strings.Contains(s.ScrubString(value), value) || bytes.Contains(s.ScrubBytes([]byte(value)), []byte(value)) {
			t.Error("response exposed broker value")
		}
	}
	req = &http.Request{URL: &url.URL{RawQuery: "service=" + ph["SECOND"]}, Header: http.Header{"X-Test": {ph["FIRST"]}}}
	if n, err = s.InjectRequest(req, "local.example"); err == nil || n != 0 || req.Header.Get("X-Test") != ph["FIRST"] {
		t.Error("denied injection modified original request")
	}
	other.EnvVar = "first"
	if _, err = NewSession([]Entry{entry, other}); err == nil {
		t.Error("ambiguous environment accepted")
	}
}

func TestVaultRoundTripAndRejections(t *testing.T) {
	v := Open(t.TempDir())
	if entries, err := v.List(); err != nil || len(entries) != 0 {
		t.Fatal("nonempty new vault")
	}
	if entries, err := v.LoadEntries(nil); err != nil || len(entries) != 0 {
		t.Fatal("new vault lookup")
	}
	if _, err := v.LoadEntries([]string{"absent"}); err == nil {
		t.Fatal("missing name")
	}
	if ok, err := v.Remove("absent"); err != nil || ok {
		t.Fatal("removed missing entry")
	}
	if _, err := v.Remove(" "); err == nil {
		t.Fatal("removed empty name")
	}
	for _, x := range []struct{ name, env, host string }{{"", "E", "local.invalid"}, {"x", "B C", "local.invalid"}, {"x", "K", "bad\u0001host"}, {"x", "K", "foo/bar"}, {"x", "K", " "}} {
		if err := v.Set(x.name, x.env, "fixture", []string{x.host}); err == nil {
			t.Error("invalid entry accepted")
		}
	}
	for _, k := range []string{"beta", "alpha"} {
		if err := v.Set(k, strings.ToUpper(k), "example-"+k, []string{"", "ONE.invalid:443", "one.invalid.", "two.invalid"}); err != nil {
			t.Fatal(err)
		}
	}
	if list, err := v.List(); err != nil || len(list) != 2 || list[0].Name != "alpha" || !slices.Equal(list[0].AllowedHosts, []string{"one.invalid", "two.invalid"}) {
		t.Fatal("wrong metadata")
	}
	for _, names := range [][]string{nil, {" beta ", "alpha"}} {
		if a, err := v.LoadEntries(names); err != nil || len(a) != 2 || a[0].Name != "alpha" || a[1].Value != "example-beta" {
			t.Fatal("invalid roundtrip")
		}
	}
	if _, err := v.LoadEntries([]string{"absent"}); err == nil {
		t.Fatal("unknown entry accepted")
	}
	if ok, err := v.Remove("missing"); err != nil || ok {
		t.Fatal("unexpected missing removal")
	}
}

func TestVaultRecoveryNeverOverwritesUnreadableFiles(t *testing.T) {
	v := Open(t.TempDir())
	set := func() error { return v.Set("a", "ENV_A", "sample", []string{"lab.invalid"}) }
	if e := set(); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(v.vaultPath)
	if e != nil {
		t.Fatal(e)
	}
	var good encryptedEnvelope
	if err := json.Unmarshal(raw, &good); err != nil {
		t.Fatal(err)
	}
	check := func(want []byte) {
		t.Helper()
		if _, e := v.List(); e == nil {
			t.Error("listed unreadable vault")
		}
		if _, e := v.LoadEntries(nil); e == nil {
			t.Error("loaded unreadable vault")
		}
		if _, e := v.Remove("a"); e == nil {
			t.Error("removed entry in unreadable vault")
		}
		if e := set(); e == nil {
			t.Error("updated unreadable vault")
		}
		if got, e := os.ReadFile(v.vaultPath); e != nil || !bytes.Equal(got, want) {
			t.Fatal("changed unreadable vault")
		}
	}
	for _, alter := range []func(*encryptedEnvelope){
		func(e *encryptedEnvelope) { e.Version++ }, func(e *encryptedEnvelope) { e.Alg = "unknown" },
		func(e *encryptedEnvelope) { e.Nonce = "?" }, func(e *encryptedEnvelope) { e.Ciphertext = "?" },
		func(e *encryptedEnvelope) { e.Nonce = "" }, func(e *encryptedEnvelope) { e.Ciphertext = "" },
	} {
		env := good
		alter(&env)
		changed, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(v.vaultPath, changed, 0600); err != nil {
			t.Fatal(err)
		}
		check(changed)
	}
	if err := os.WriteFile(v.vaultPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(v.keyPath); err != nil {
		t.Fatal(err)
	}
	check(raw)
	if _, err := os.Lstat(v.keyPath); !os.IsNotExist(err) {
		t.Error("created a new key for an existing locked vault")
	}
	if err := os.WriteFile(v.keyPath, []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	check(raw)
}
