package secretbroker

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pineandpeat/fencectl/internal/fsutil"
	"github.com/pineandpeat/fencectl/internal/strictjson"
)

// MaxValueBytes bounds a single stored text value, excluding a terminal newline.
const MaxValueBytes = 64 << 10
const maxVaultBytes = 16 << 20

var environmentName = regexp.MustCompile(`^[A-Za-z_][A-Za-z_0-9]*$`)

func validateBinding(envVar, value string) error {
	if !environmentName.MatchString(envVar) {
		return fmt.Errorf("expected a portable environment variable name")
	}
	if value == "" || len(value) > MaxValueBytes || !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("expected nonempty UTF-8 text without NUL, up to 64 KiB")
	}
	return nil
}

// Entry represents a domain-bound credential stored in the local encrypted vault.
type Entry struct {
	Name         string   `json:"name"`
	EnvVar       string   `json:"env_var"`
	AllowedHosts []string `json:"allowed_hosts"`
	Value        string   `json:"value"`
	UpdatedAt    string   `json:"updated_at"`
}

// EntryMeta is the redacted summary returned by List() — never includes plaintext Value.
type EntryMeta struct {
	Name         string   `json:"name"`
	EnvVar       string   `json:"env_var"`
	AllowedHosts []string `json:"allowed_hosts"`
	UpdatedAt    string   `json:"updated_at"`
}

type vaultPlaintext struct {
	Version int              `json:"version"`
	Entries map[string]Entry `json:"entries"`
}

type encryptedEnvelope struct {
	Version    int    `json:"version"`
	Alg        string `json:"alg"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// Vault manages locally AES-256-GCM encrypted domain-bound secrets in ~/.fencectl/.
type Vault struct {
	dir       string
	vaultPath string
	keyPath   string
}

// DefaultDir returns ~/.fencectl.
func DefaultDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".fencectl"
	}
	return filepath.Join(home, ".fencectl")
}

// Open returns a Vault rooted at dir (or ~/.fencectl when empty).
func Open(dir string) *Vault {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultDir()
	}
	return &Vault{
		dir:       dir,
		vaultPath: filepath.Join(dir, "secrets.vault"),
		keyPath:   filepath.Join(dir, "vault.key"),
	}
}

// Path returns the encrypted vault file path.
func (v *Vault) Path() string { return v.vaultPath }

// Set encrypts and stores a domain-bound secret in the local vault.
func (v *Vault) Set(name, envVar, value string, allowedHosts []string) error {
	name = strings.TrimSpace(name)
	envVar = strings.TrimSpace(envVar)
	if name == "" || !utf8.ValidString(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return fmt.Errorf("expected a printable secret name")
	}
	if err := validateBinding(envVar, value); err != nil {
		return err
	}
	cleanHosts, err := normalizeHostPatterns(allowedHosts)
	if err != nil {
		return err
	}

	unlock, err := fsutil.LockFile(v.vaultPath)
	if err != nil {
		return fmt.Errorf("lock secret vault: %w", err)
	}
	defer unlock()

	key, err := v.loadOrCreateKey()
	if err != nil {
		return err
	}
	data, err := v.loadUnlocked(key)
	if err != nil {
		return err
	}
	data.Entries[name] = Entry{
		Name:         name,
		EnvVar:       envVar,
		AllowedHosts: cleanHosts,
		Value:        value,
		UpdatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	return v.saveUnlocked(key, data)
}

// List returns sorted metadata for all stored secrets without exposing plaintext values.
func (v *Vault) List() ([]EntryMeta, error) {
	unlock, err := fsutil.LockFile(v.vaultPath)
	if err != nil {
		return nil, fmt.Errorf("lock secret vault: %w", err)
	}
	defer unlock()

	if _, err := os.Lstat(v.vaultPath); os.IsNotExist(err) {
		return nil, nil
	}
	key, err := v.loadExistingKey()
	if err != nil {
		return nil, err
	}
	data, err := v.loadUnlocked(key)
	if err != nil {
		return nil, err
	}
	out := make([]EntryMeta, 0, len(data.Entries))
	for _, e := range data.Entries {
		out = append(out, EntryMeta{
			Name:         e.Name,
			EnvVar:       e.EnvVar,
			AllowedHosts: append([]string(nil), e.AllowedHosts...),
			UpdatedAt:    e.UpdatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Remove deletes a secret by name. Returns true if it existed.
func (v *Vault) Remove(name string) (bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return false, fmt.Errorf("secret name is required")
	}
	unlock, err := fsutil.LockFile(v.vaultPath)
	if err != nil {
		return false, fmt.Errorf("lock secret vault: %w", err)
	}
	defer unlock()

	if _, err := os.Lstat(v.vaultPath); os.IsNotExist(err) {
		return false, nil
	}
	key, err := v.loadExistingKey()
	if err != nil {
		return false, err
	}
	data, err := v.loadUnlocked(key)
	if err != nil {
		return false, err
	}
	if _, ok := data.Entries[name]; !ok {
		return false, nil
	}
	delete(data.Entries, name)
	if err := v.saveUnlocked(key, data); err != nil {
		return false, err
	}
	return true, nil
}

// LoadEntries loads the requested secret entries (or all entries if names is empty)
// to initialize an ephemeral broker session.
func (v *Vault) LoadEntries(names []string) ([]Entry, error) {
	unlock, err := fsutil.LockFile(v.vaultPath)
	if err != nil {
		return nil, fmt.Errorf("lock secret vault: %w", err)
	}
	defer unlock()

	if _, err := os.Lstat(v.vaultPath); os.IsNotExist(err) {
		if len(names) > 0 {
			return nil, fmt.Errorf("secret vault %q does not exist (run `fencectl secret set` first)", v.vaultPath)
		}
		return nil, nil
	}
	key, err := v.loadExistingKey()
	if err != nil {
		return nil, err
	}
	data, err := v.loadUnlocked(key)
	if err != nil {
		return nil, err
	}

	var out []Entry
	if len(names) == 0 {
		for _, e := range data.Entries {
			out = append(out, e)
		}
	} else {
		for _, n := range names {
			e, ok := data.Entries[strings.TrimSpace(n)]
			if !ok {
				return nil, fmt.Errorf("secret %q not found in vault", n)
			}
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (v *Vault) loadOrCreateKey() ([]byte, error) {
	if err := os.MkdirAll(v.dir, 0o700); err != nil {
		return nil, fmt.Errorf("create vault dir: %w", err)
	}
	if key, err := v.loadExistingKey(); err == nil {
		return key, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	// Never replace a missing key while an existing vault may still be recoverable.
	if _, err := os.Lstat(v.vaultPath); err == nil {
		return nil, fmt.Errorf("existing vault has no key; restore the original vault key before writing")
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("inspect vault before key creation: %w", err)
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate vault key: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(key) + "\n"
	if err := fsutil.WriteNew(v.keyPath, []byte(encoded), 0600); err != nil {
		if os.IsExist(err) {
			return v.loadExistingKey()
		}
		return nil, fmt.Errorf("create vault key: %w", err)
	}
	return key, nil
}

func (v *Vault) loadExistingKey() ([]byte, error) {
	raw, err := fsutil.ReadRegular(v.keyPath, 4096)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("corrupt vault key %q (expected 32-byte AES-256 key)", v.keyPath)
	}
	return key, nil
}

func (v *Vault) loadUnlocked(key []byte) (*vaultPlaintext, error) {
	raw, err := fsutil.ReadRegular(v.vaultPath, maxVaultBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return &vaultPlaintext{Version: 1, Entries: make(map[string]Entry)}, nil
		}
		return nil, fmt.Errorf("read secret vault: %w", err)
	}
	var env encryptedEnvelope
	obj, err := strictjson.Decode(raw)
	if err != nil || len(obj) != 4 || obj["version"] == nil || obj["alg"] == nil || obj["nonce"] == nil || obj["ciphertext"] == nil || json.Unmarshal(raw, &env) != nil {
		return nil, fmt.Errorf("corrupt or ambiguous secret vault envelope, refusing to overwrite")
	}
	if env.Version != 1 {
		return nil, fmt.Errorf("unsupported secret vault version %d", env.Version)
	}
	if env.Alg != "AES-256-GCM" {
		return nil, fmt.Errorf("unsupported secret vault algorithm")
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode vault nonce: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode vault ciphertext: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid vault nonce length")
	}
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt secret vault (tampered or wrong key): %w", err)
	}
	var data vaultPlaintext
	if err := json.Unmarshal(pt, &data); err != nil {
		return nil, fmt.Errorf("parse decrypted vault payload: %w", err)
	}
	if data.Version != 1 {
		return nil, fmt.Errorf("unsupported secret vault payload version %d", data.Version)
	}
	if data.Entries == nil {
		return nil, fmt.Errorf("incomplete vault entries, refusing to overwrite")
	}
	return &data, nil
}

func (v *Vault) saveUnlocked(key []byte, data *vaultPlaintext) error {
	pt, err := json.Marshal(data)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	ct := gcm.Seal(nil, nonce, pt, nil)
	env := encryptedEnvelope{
		Version:    1,
		Alg:        "AES-256-GCM",
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	encoded, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	if len(encoded)+1 > maxVaultBytes {
		return fmt.Errorf("encrypted vault exceeds 16 MiB, refusing to overwrite")
	}
	return fsutil.AtomicWriteFile(v.vaultPath, append(encoded, '\n'), 0o600)
}

func normalizeHostPatterns(hosts []string) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	for _, raw := range hosts {
		h := strings.ToLower(strings.TrimSpace(raw))
		if h == "" {
			continue
		}
		for i := 0; i < len(h); i++ {
			if h[i] < 0x20 || h[i] == 0x7f {
				return nil, fmt.Errorf("invalid host pattern %q: control character not allowed", raw)
			}
		}
		if strings.ContainsAny(h, " \t/@\\") {
			return nil, fmt.Errorf("invalid host pattern %q: must be a bare domain (e.g. api.github.com)", raw)
		}
		if bare, _, err := net.SplitHostPort(h); err == nil {
			h = bare
		}
		h = strings.TrimSuffix(h, ".")
		if h == "*" || h == "*." || h == "" {
			return nil, fmt.Errorf("overly broad wildcard host %q is forbidden; bind to a concrete domain", raw)
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one --host domain binding is required (e.g. --host api.github.com)")
	}
	sort.Strings(out)
	return out, nil
}
