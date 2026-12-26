package audit

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pineandpeat/fencectl/internal/fsutil"
)

const AttestationSchemaV1 = "fencectl.attestation/v1"

// AttestationPayload is the canonical signed metadata summarizing a hash-chained audit ledger.
type AttestationPayload struct {
	Schema          string `json:"schema"`
	GeneratedAt     string `json:"generated_at"`
	FencectlVersion string `json:"fencectl_version"`
	EntriesCount    int    `json:"entries_count"`
	HeadSeq         int64  `json:"head_seq"`
	HeadHash        string `json:"head_hash"`
	ChainValid      bool   `json:"chain_valid"`
	Allowed         int    `json:"allowed"`
	Confirmed       int    `json:"confirmed"`
	Denied          int    `json:"denied"`
}

// Attestation wraps an AttestationPayload with an Ed25519 public key and detached signature.
type Attestation struct {
	Payload   AttestationPayload `json:"payload"`
	Algorithm string             `json:"algorithm"`
	PublicKey string             `json:"public_key_ed25519"`
	Signature string             `json:"signature_ed25519"`
}

// DefaultKeyDir returns ~/.fencectl/keys.
func DefaultKeyDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".fencectl-keys"
	}
	return filepath.Join(home, ".fencectl", "keys")
}

// LoadOrGenerateSigningKey loads an existing Ed25519 keypair from keyDir or generates a new one.
func LoadOrGenerateSigningKey(keyDir string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if strings.TrimSpace(keyDir) == "" {
		keyDir = DefaultKeyDir()
	}
	privPath := filepath.Join(keyDir, "signing.key")
	pubPath := filepath.Join(keyDir, "signing.pub")

	unlock, err := fsutil.LockFile(privPath)
	if err != nil {
		return nil, nil, fmt.Errorf("lock signing keys: %w", err)
	}
	defer unlock()
	rawPriv, err := fsutil.ReadRegular(privPath, 4096)
	if err == nil {
		seed, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(rawPriv)))
		if decErr != nil {
			return nil, nil, fmt.Errorf("decode signing key: %w", decErr)
		}
		var priv ed25519.PrivateKey
		switch len(seed) {
		case ed25519.SeedSize:
			priv = ed25519.NewKeyFromSeed(seed)
		case ed25519.PrivateKeySize:
			priv = ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize])
			if !priv.Equal(ed25519.PrivateKey(seed)) {
				return nil, nil, fmt.Errorf("inconsistent Ed25519 signing key")
			}
		default:
			return nil, nil, fmt.Errorf("invalid Ed25519 key size: %d", len(seed))
		}
		pub := priv.Public().(ed25519.PublicKey)
		if _, err := os.Lstat(pubPath); err == nil {
			existing, err := LoadPublicKey(pubPath)
			if err != nil || !pub.Equal(existing) {
				return nil, nil, fmt.Errorf("public signing key does not match private key")
			}
		} else if !os.IsNotExist(err) {
			return nil, nil, err
		}
		return pub, priv, nil
	}
	if !os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("read signing key %q: %w", privPath, err)
	}

	if _, err := os.Lstat(pubPath); err == nil || !os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("private key missing, refusing to replace existing public key at %q", pubPath)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate Ed25519 keypair: %w", err)
	}
	if err := fsutil.WriteNew(privPath, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0600); err != nil {
		return nil, nil, fmt.Errorf("create private signing key: %w", err)
	}
	if err := fsutil.WriteNew(pubPath, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return nil, nil, fmt.Errorf("write public signing key: %w", err)
	}
	return pub, priv, nil
}

// CreateAttestation verifies the audit ledger and produces an Ed25519-signed attestation bundle.
func CreateAttestation(ledger *Ledger, priv ed25519.PrivateKey, version string) (*Attestation, error) {
	if ledger == nil {
		return nil, fmt.Errorf("audit ledger is nil")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key")
	}
	sum, entries, err := ledger.SummarizeRecent(1)
	if err != nil {
		return nil, err
	}
	if !sum.ChainValid {
		return nil, fmt.Errorf("refusing to sign tampered audit ledger (SHA-256 hash chain invalid)")
	}

	headSeq := int64(0)
	headHash := genesisHash
	if len(entries) > 0 {
		last := entries[len(entries)-1]
		headSeq = last.Seq
		headHash = last.Hash
	}

	payload := AttestationPayload{
		Schema:          AttestationSchemaV1,
		GeneratedAt:     time.Now().UTC().Format(time.RFC3339),
		FencectlVersion: version,
		EntriesCount:    sum.Total,
		HeadSeq:         headSeq,
		HeadHash:        headHash,
		ChainValid:      sum.ChainValid,
		Allowed:         sum.Allowed,
		Confirmed:       sum.Confirmed,
		Denied:          sum.Denied,
	}

	canonical, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, canonical)
	pub := priv.Public().(ed25519.PublicKey)

	return &Attestation{
		Payload:   payload,
		Algorithm: "ed25519",
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// VerifyAttestation cryptographically validates an offline Ed25519 attestation bundle.
func VerifyAttestation(att *Attestation) error {
	return VerifyAttestationWithKey(att, nil)
}

// VerifyAttestationWithKey validates an offline Ed25519 attestation bundle and, when
// trustedPub is non-empty, enforces constant-time key pinning against the trusted public key.
func VerifyAttestationWithKey(att *Attestation, trustedPub ed25519.PublicKey) error {
	if att == nil {
		return fmt.Errorf("attestation is nil")
	}
	if att.Payload.Schema != AttestationSchemaV1 {
		return fmt.Errorf("unsupported attestation schema %q", att.Payload.Schema)
	}
	if att.Algorithm != "ed25519" {
		return fmt.Errorf("unsupported signature algorithm %q", att.Algorithm)
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(att.PublicKey))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid Ed25519 public key")
	}
	if len(trustedPub) > 0 {
		if len(trustedPub) != ed25519.PublicKeySize || subtle.ConstantTimeCompare(pub, trustedPub) != 1 {
			return fmt.Errorf("attestation public key does not match trusted Ed25519 public key")
		}
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(att.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid Ed25519 signature")
	}
	canonical, err := json.Marshal(att.Payload)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), canonical, sig) {
		return fmt.Errorf("Ed25519 signature verification failed (attestation tampered)")
	}
	if !att.Payload.ChainValid {
		return fmt.Errorf("attestation reports invalid SHA-256 hash chain")
	}
	return nil
}

// LoadPublicKey reads a base64-encoded Ed25519 public key from path.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := fsutil.ReadRegular(path, 4096)
	if err != nil {
		return nil, fmt.Errorf("read public key %q: %w", path, err)
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key in %q", path)
	}
	return ed25519.PublicKey(pub), nil
}
