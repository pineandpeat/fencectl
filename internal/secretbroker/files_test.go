package secretbroker

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVaultReadWriteRequireTheSameValidMetadata(t *testing.T) {
	vault := Open(t.TempDir())
	hosts := []string{"api.invalid"}
	for _, bad := range []struct{ name, env, value string }{
		{"test", "TEST", ""}, {"test", "INVALID=ENV", "synthetic"}, {"test", "1INVALID", "synthetic"}, {"test", "NAME\x00", "synthetic"}, {"test", "TOK-EN", "synthetic"}, {"test\nlabel", "ENV", "synthetic"}, {"test", "ENV", "\xff"}, {"test", "ENV", "\x00"}, {"test", "ENV", strings.Repeat("s", 65537)},
	} {
		if err := vault.Set(bad.name, bad.env, bad.value, hosts); err == nil {
			t.Error("accepted inconsistent metadata or value")
		}
	}
	if _, err := os.Stat(vault.Path()); !os.IsNotExist(err) {
		t.Error("created a vault for invalid input")
	}
	for _, entry := range []Entry{{EnvVar: "", Value: "VALUE", AllowedHosts: hosts}, {EnvVar: "NO_VALUE", AllowedHosts: hosts}, {EnvVar: "1INVALID", Value: "VALUE", AllowedHosts: hosts}} {
		if _, err := NewSession([]Entry{entry}); err == nil {
			t.Error("accepted unusable broker session")
		}
	}
}

func TestVaultRejectsAmbiguousEnvelopeAndKeepsOriginalBytes(t *testing.T) {
	v := Open(t.TempDir())
	set := func() error { return v.Set("demo", "DEMO", "fixture", []string{"lab.invalid"}) }
	if err := set(); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(v.Path())
	if err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{`"version":2,`, `"VERSION":2,`, `"next_format":true,`} {
		raw := bytes.Replace(good, []byte("{"), []byte("{"+extra), 1)
		if err := os.WriteFile(v.Path(), raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := v.List(); err == nil {
			t.Error("read ambiguous envelope")
		}
		if _, err := v.Remove("demo"); err == nil {
			t.Error("deleted from ambiguous envelope")
		}
		if err := set(); err == nil {
			t.Error("replaced ambiguous envelope")
		}
		if after, err := os.ReadFile(v.Path()); err != nil || !bytes.Equal(after, raw) {
			t.Error("lost original file")
		}
	}
	if err := os.WriteFile(v.Path(), good, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{v.keyPath, v.Path()} {
		moved := path + ".old"
		if err := os.Rename(path, moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(moved, path); err != nil {
			t.Skip(err)
		}
		if _, err := v.List(); err == nil {
			t.Error("read a linked vault or key")
		}
		if err := set(); err == nil {
			t.Error("wrote through a linked vault or key")
		}
		if stat, err := os.Lstat(path); err != nil || stat.Mode()&os.ModeSymlink == 0 {
			t.Fatal("replaced user's symlink")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(moved, path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUnavailableVaultIsNotAnEmptyVault(t *testing.T) {
	dir := t.TempDir()
	blocked := filepath.Join(dir, "file")
	if err := os.WriteFile(blocked, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	v := Open(blocked)
	if err := v.Set("demo", "DEMO", "fixture", []string{"api.invalid"}); err == nil {
		t.Fatal("stored in a file")
	}
	if _, err := v.List(); err == nil {
		t.Error("listed unavailable vault")
	}
	if _, err := v.LoadEntries(nil); err == nil {
		t.Error("loaded unavailable vault")
	}
	if _, err := v.Remove("demo"); err == nil {
		t.Error("removed from unavailable vault")
	}
	if _, err := v.loadOrCreateKey(); err == nil {
		t.Fatal("key saved in a file")
	}
	if body, err := os.ReadFile(blocked); err != nil || string(body) != "existing" {
		t.Fatal("changed file")
	}
}
