package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMissingPrivateKeyNeverReplacesTrustedPublicKey(t *testing.T) {
	dir := t.TempDir()
	_, _, err := LoadOrGenerateSigningKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "signing.pub")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "signing.key")
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrGenerateSigningKey(dir); err == nil {
		t.Error("regenerated over a prior public key")
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != string(before) {
		t.Error("lost original verification key")
	}
	if _, err := os.Stat(key); !os.IsNotExist(err) {
		t.Error("created inconsistent key files")
	}
}
