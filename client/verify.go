package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"
)

// ValidateRelativeURI ensures a registry URI is a strictly clean, single-root
// relative POSIX path with zero traversal, absolute prefixes, or query strings.
func ValidateRelativeURI(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" || strings.HasPrefix(u, "/") || strings.ContainsAny(u, "\\:\x00?#") {
		return "", fmt.Errorf("%w: %q", ErrUnsafeURI, raw)
	}
	for _, seg := range strings.Split(u, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") {
			return "", fmt.Errorf("%w: forbidden segment in %q", ErrUnsafeURI, raw)
		}
	}
	clean := path.Clean(u)
	if clean != u || strings.HasPrefix(clean, "..") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("%w: non-canonical path %q", ErrUnsafeURI, raw)
	}
	return clean, nil
}

// DecodeSignature parses an Ed25519 signature encoded as 128 hex chars or 64 raw bytes.
func DecodeSignature(raw []byte) ([]byte, error) {
	if len(raw) == ed25519.SignatureSize {
		return bytes.Clone(raw), nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == ed25519.SignatureSize*2 {
		sig, err := hex.DecodeString(trimmed)
		if err == nil && len(sig) == ed25519.SignatureSize {
			return sig, nil
		}
	}
	return nil, fmt.Errorf("%w: malformed Ed25519 signature", ErrSignatureInvalid)
}

// VerifyIndexSignature verifies index.json.sig against PinnedHubKeys over exact
// canonical RFC 8785 JCS index.json bytes, and validates all index invariants.
func VerifyIndexSignature(indexBytes, sigBytes []byte, pinnedHubKeys []ed25519.PublicKey) (Index, error) {
	if len(pinnedHubKeys) == 0 {
		return Index{}, fmt.Errorf("%w: at least one PinnedHubKey is required", ErrInvalidConfig)
	}
	sig, err := DecodeSignature(sigBytes)
	if err != nil {
		return Index{}, err
	}
	verified := false
	for _, pub := range pinnedHubKeys {
		if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, indexBytes, sig) {
			verified = true
			break
		}
	}
	if !verified {
		return Index{}, fmt.Errorf("%w: index.json signature did not match any PinnedHubKey", ErrSignatureInvalid)
	}

	canon, err := CanonicalizeJSON(indexBytes)
	if err != nil {
		return Index{}, fmt.Errorf("%w: %v", ErrInvalidIndex, err)
	}
	if !bytes.Equal(bytes.TrimSuffix(indexBytes, []byte("\n")), canon) {
		return Index{}, fmt.Errorf("%w: index.json is not canonical RFC 8785 JCS", ErrInvalidIndex)
	}

	var idx Index
	if err := json.Unmarshal(indexBytes, &idx); err != nil {
		return Index{}, fmt.Errorf("%w: decode index.json: %v", ErrInvalidIndex, err)
	}
	if err := ValidateIndex(idx); err != nil {
		return Index{}, err
	}
	return idx, nil
}

// ValidateIndex validates schema_version, generated_at, sequence, and every skill entry.
func ValidateIndex(idx Index) error {
	if idx.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %d", ErrInvalidIndex, idx.SchemaVersion)
	}
	if idx.Sequence == 0 {
		return fmt.Errorf("%w: sequence must be >= 1", ErrInvalidIndex)
	}
	if _, err := time.Parse(time.RFC3339, idx.GeneratedAt); err != nil {
		return fmt.Errorf("%w: generated_at must be RFC3339 UTC: %v", ErrInvalidIndex, err)
	}
	seen := make(map[string]struct{}, len(idx.Skills))
	for _, sk := range idx.Skills {
		if err := validateSkillEntry(sk); err != nil {
			return err
		}
		key := sk.Name + "@" + sk.Version
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%w: duplicate skill entry %s", ErrInvalidIndex, key)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func validateSkillEntry(sk SkillEntry) error {
	if strings.TrimSpace(sk.Name) == "" || strings.ContainsAny(sk.Name, `/\:| `) {
		return fmt.Errorf("%w: invalid skill name %q", ErrInvalidIndex, sk.Name)
	}
	if _, err := ParseSemVer(sk.Version); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidIndex, err)
	}
	if sk.TrustTier != TrustTierCorporate && sk.TrustTier != TrustTierEphemeral {
		return fmt.Errorf("%w: invalid trust_tier %q for %s", ErrInvalidIndex, sk.TrustTier, sk.Name)
	}
	if sk.Mode != ModeReadOnly && sk.Mode != ModeMutating {
		return fmt.Errorf("%w: invalid mode %q for %s", ErrInvalidIndex, sk.Mode, sk.Name)
	}
	if _, err := ParsePublicKeyHex(sk.AuthorPubKey); err != nil {
		return fmt.Errorf("%w: invalid author_pubkey for %s: %v", ErrInvalidIndex, sk.Name, err)
	}
	if len(sk.BundleSHA256) != 64 || sk.BundleSizeBytes <= 0 {
		return fmt.Errorf("%w: invalid bundle digest or size for %s", ErrInvalidIndex, sk.Name)
	}
	if _, err := ValidateRelativeURI(sk.URI); err != nil {
		return err
	}
	return nil
}

// CheckAntiRollback rejects any catalog whose sequence regressed below lastSeen.
func CheckAntiRollback(idx Index, lastSeen uint64) error {
	if idx.Sequence < lastSeen {
		return fmt.Errorf("%w: index sequence %d < last seen %d", ErrRollbackDetected, idx.Sequence, lastSeen)
	}
	return nil
}

// CheckAntiDowngrade rejects installing targetVersion when older than installedVersion.
func CheckAntiDowngrade(installedVersion, targetVersion string) error {
	if strings.TrimSpace(installedVersion) == "" {
		return nil
	}
	inst, err := ParseSemVer(installedVersion)
	if err != nil {
		return fmt.Errorf("%w: invalid installed version %q: %v", ErrInvalidConfig, installedVersion, err)
	}
	tgt, err := ParseSemVer(targetVersion)
	if err != nil {
		return fmt.Errorf("%w: invalid target version %q: %v", ErrInvalidIndex, targetVersion, err)
	}
	if CompareSemVer(tgt, inst) < 0 {
		return fmt.Errorf("%w: target %s < installed %s", ErrDowngradeDetected, targetVersion, installedVersion)
	}
	return nil
}

// VerifyBundleIntegrity checks constant-time bundle SHA-256, optional author key
// pinning, internal .vxpkg structure, manifest consistency, internal wasm SHA-256,
// and Ed25519 author signature over RFC 8785 JCS canonical SkillManifest.
func VerifyBundleIntegrity(entry SkillEntry, bundleBytes []byte, pinnedAuthors []ed25519.PublicKey) (VerifiedBundle, error) {
	if int64(len(bundleBytes)) != entry.BundleSizeBytes {
		return VerifiedBundle{}, fmt.Errorf("%w: bundle size %d != expected %d", ErrHashMismatch, len(bundleBytes), entry.BundleSizeBytes)
	}
	sum := sha256.Sum256(bundleBytes)
	actualBundleHash := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actualBundleHash), []byte(strings.ToLower(entry.BundleSHA256))) != 1 {
		return VerifiedBundle{}, fmt.Errorf("%w: bundle sha256 mismatch", ErrHashMismatch)
	}

	authorPub, err := ParsePublicKeyHex(entry.AuthorPubKey)
	if err != nil {
		return VerifiedBundle{}, err
	}
	if len(pinnedAuthors) > 0 && !containsPubKey(pinnedAuthors, authorPub) {
		return VerifiedBundle{}, fmt.Errorf("%w: author %s not pinned", ErrUntrustedAuthor, KeyFingerprint(authorPub))
	}

	manifest, rawManifest, wasmBytes, err := ReadBundleBytes(bundleBytes)
	if err != nil {
		return VerifiedBundle{}, err
	}
	if err := ValidateManifestBasic(manifest); err != nil {
		return VerifiedBundle{}, err
	}
	if manifest.Name != entry.Name || manifest.Version != entry.Version || manifest.TrustTier != entry.TrustTier {
		return VerifiedBundle{}, fmt.Errorf("%w: manifest metadata does not match index entry", ErrBundleInvalid)
	}

	if err := VerifyManifestSignature(authorPub, manifest, wasmBytes); err != nil {
		return VerifiedBundle{}, err
	}

	return VerifiedBundle{
		Entry:       entry,
		Manifest:    manifest,
		RawManifest: rawManifest,
		WasmBytes:   wasmBytes,
		BundleBytes: bundleBytes,
	}, nil
}

// VerifyManifestSignature verifies an Ed25519 author signature over RFC 8785 JCS
// canonical SkillManifest bytes and constant-time SHA-256 over raw wasmBytes.
func VerifyManifestSignature(pub ed25519.PublicKey, manifest SkillManifest, wasmBytes []byte) error {
	manifest.Normalize()
	sigBytes, err := DecodeSignature([]byte(manifest.Signature))
	if err != nil {
		return err
	}
	payload, err := CanonicalManifestSigningBytes(manifest)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, sigBytes) {
		return fmt.Errorf("%w: skill manifest Ed25519 signature invalid", ErrSignatureInvalid)
	}
	wasmSum := sha256.Sum256(wasmBytes)
	actualWasmHash := hex.EncodeToString(wasmSum[:])
	if subtle.ConstantTimeCompare([]byte(actualWasmHash), []byte(manifest.WasmSHA256)) != 1 {
		return fmt.Errorf("%w: internal skill.wasm sha256 mismatch", ErrHashMismatch)
	}
	return nil
}

func containsPubKey(list []ed25519.PublicKey, target ed25519.PublicKey) bool {
	for _, k := range list {
		if subtle.ConstantTimeCompare(k, target) == 1 {
			return true
		}
	}
	return false
}
