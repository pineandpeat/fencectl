package audit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"sync"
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
func TestSigningKeyPairStaysConsistentAcrossCallers(t *testing.T) {
	dir := t.TempDir()
	results := make([]ed25519.PublicKey, 8)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			pub, _, err := LoadOrGenerateSigningKey(dir)
			if err != nil {
				t.Error(err)
				return
			}
			results[i] = pub
		})
	}
	wg.Wait()
	for _, key := range results {
		if len(key) != ed25519.PublicKeySize || !bytes.Equal(key, results[0]) {
			t.Fatal("callers did not see the same identity")
		}
	}
	path := filepath.Join(dir, "signing.pub")
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrGenerateSigningKey(dir); err == nil {
		t.Error("ignored mismatched public file")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "signing.key"), []byte(base64.StdEncoding.EncodeToString(make([]byte, ed25519.PrivateKeySize))), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrGenerateSigningKey(dir); err == nil {
		t.Error("ignored inconsistent key file")
	}
}
