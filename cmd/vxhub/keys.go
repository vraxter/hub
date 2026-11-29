package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/vraxter/hub/client"
)

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// GenerateKeyPair creates a fresh CSPRNG Ed25519 keypair (0600 private hex, 0644 public hex).
func GenerateKeyPair(privPath, pubPath string) (pubHex, fingerprint string, err error) {
	if strings.TrimSpace(privPath) == "" || strings.TrimSpace(pubPath) == "" {
		return "", "", errors.New("--out-priv and --out-pub are required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate Ed25519 keypair: %w", err)
	}
	defer zeroBytes(priv)

	privHex := []byte(hex.EncodeToString(priv) + "\n")
	defer zeroBytes(privHex)
	pubHex = hex.EncodeToString(pub)

	if err := writeFileSynced(privPath, privHex, 0o600); err != nil {
		return "", "", fmt.Errorf("write private key: %w", err)
	}
	if err := writeFileSynced(pubPath, []byte(pubHex+"\n"), 0o644); err != nil {
		return "", "", fmt.Errorf("write public key: %w", err)
	}
	return pubHex, client.KeyFingerprint(pub), nil
}

// LoadPrivateKey loads a raw (32B/64B) or hex (64/128 char) Ed25519 private key.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	defer zeroBytes(raw)

	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == ed25519.SeedSize*2 || len(trimmed) == ed25519.PrivateKeySize*2 {
		if dec, decErr := hex.DecodeString(trimmed); decErr == nil {
			defer zeroBytes(dec)
			return validateOrDerivePrivKey(dec)
		}
	}
	return validateOrDerivePrivKey(raw)
}

func validateOrDerivePrivKey(raw []byte) (ed25519.PrivateKey, error) {
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		derived := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
		if !bytes.Equal(derived[ed25519.SeedSize:], raw[ed25519.SeedSize:]) {
			zeroBytes(derived)
			return nil, errors.New("64-byte Ed25519 private key failed public-key consistency check")
		}
		return derived, nil
	default:
		return nil, fmt.Errorf("private key must be 32B/64B raw or 64/128 hex chars, got %d bytes", len(raw))
	}
}

func collectAuthorPubKeys(explicitDir, absOut string) ([]ed25519.PublicKey, error) {
	var dirs []string
	if strings.TrimSpace(explicitDir) != "" {
		dirs = append(dirs, explicitDir)
	} else {
		dirs = append(dirs, filepath.Join(absOut, "keys", "authors"), filepath.Join(absOut, "keys"))
	}
	seen := make(map[string]struct{})
	var keys []ed25519.PublicKey
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			if os.IsNotExist(err) && strings.TrimSpace(explicitDir) == "" {
				continue
			}
			return nil, fmt.Errorf("read author keys dir %q: %w", d, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".pub") {
				continue
			}
			pub, err := client.LoadPublicKey(filepath.Join(d, e.Name()))
			if err != nil {
				return nil, err
			}
			h := hex.EncodeToString(pub)
			if _, ok := seen[h]; !ok {
				seen[h] = struct{}{}
				keys = append(keys, pub)
			}
		}
	}
	return keys, nil
}

func writeFileSynced(path string, data []byte, perm os.FileMode) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
	sErr := f.Sync()
	cErr := f.Close()
	if wErr != nil {
		return wErr
	}
	if sErr != nil {
		return sErr
	}
	return cErr
}
