package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/vraxter/hub/client"
)

// BuildConfig controls scanning .vxpkg packages, verifying internal author
// signatures, canonicalizing index.json (RFC 8785 JCS), and signing index.json.sig.
type BuildConfig struct {
	PackagesDir   string
	AuthorKeysDir string
	PrivKeyPath   string
	Sequence      uint64
	OutDir        string
	Now           func() time.Time
}

// BuildResult summarizes a signed registry build.
type BuildResult struct {
	IndexPath   string `json:"index_path"`
	SigPath     string `json:"sig_path"`
	Sequence    uint64 `json:"sequence"`
	SkillsCount int    `json:"skills_count"`
	HubPubHex   string `json:"hub_pub_hex"`
	Fingerprint string `json:"fingerprint"`
}

// VerifyResult summarizes an offline registry audit.
type VerifyResult struct {
	Valid          bool   `json:"valid"`
	Sequence       uint64 `json:"sequence"`
	GeneratedAt    string `json:"generated_at"`
	SkillsVerified int    `json:"skills_verified"`
	HubFingerprint string `json:"hub_fingerprint"`
}

type packageMetaSidecar struct {
	Mode        string   `json:"mode"`
	Category    string   `json:"category"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
}

// BuildRegistry scans packagesDir for signed .vxpkg bundles, validates each
// manifest and internal author signature, emits RFC 8785 JCS index.json and
// Ed25519 index.json.sig in outDir.
func BuildRegistry(cfg BuildConfig) (BuildResult, error) {
	if strings.TrimSpace(cfg.PackagesDir) == "" || strings.TrimSpace(cfg.PrivKeyPath) == "" || strings.TrimSpace(cfg.OutDir) == "" {
		return BuildResult{}, errors.New("--packages-dir, --key, and --out-dir are required")
	}
	if cfg.Sequence == 0 {
		return BuildResult{}, errors.New("--sequence must be >= 1")
	}
	clock := cfg.Now
	if clock == nil {
		clock = time.Now
	}

	priv, err := LoadPrivateKey(cfg.PrivKeyPath)
	if err != nil {
		return BuildResult{}, err
	}
	defer zeroBytes(priv)
	hubPub := priv.Public().(ed25519.PublicKey)

	absOut, err := filepath.Abs(cfg.OutDir)
	if err != nil {
		return BuildResult{}, err
	}
	absPkgs, err := filepath.Abs(cfg.PackagesDir)
	if err != nil {
		return BuildResult{}, err
	}

	authorKeys, err := collectAuthorPubKeys(cfg.AuthorKeysDir, absOut)
	if err != nil {
		return BuildResult{}, err
	}
	if len(authorKeys) == 0 {
		return BuildResult{}, errors.New("no author public keys (*.pub) found to verify skill bundles")
	}

	var entries []client.SkillEntry
	err = filepath.WalkDir(absPkgs, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".vxpkg") {
			return nil
		}
		ent, err := buildSkillEntry(absOut, p, authorKeys)
		if err != nil {
			return fmt.Errorf("bundle %s: %w", p, err)
		}
		entries = append(entries, ent)
		return nil
	})
	if err != nil {
		return BuildResult{}, err
	}
	if len(entries) == 0 {
		return BuildResult{}, fmt.Errorf("no .vxpkg bundles found in %q", absPkgs)
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Name != entries[j].Name {
			return entries[i].Name < entries[j].Name
		}
		a, errA := client.ParseSemVer(entries[i].Version)
		b, errB := client.ParseSemVer(entries[j].Version)
		if errA == nil && errB == nil {
			return client.CompareSemVer(a, b) < 0
		}
		return entries[i].Version < entries[j].Version
	})

	idx := client.Index{
		SchemaVersion: client.SchemaVersion,
		GeneratedAt:   clock().UTC().Format(time.RFC3339),
		Sequence:      cfg.Sequence,
		Skills:        entries,
	}
	if err := client.ValidateIndex(idx); err != nil {
		return BuildResult{}, err
	}
	canonBytes, err := client.CanonicalMarshal(idx)
	if err != nil {
		return BuildResult{}, err
	}
	sigHex := hex.EncodeToString(ed25519.Sign(priv, canonBytes))

	idxPath := filepath.Join(absOut, "index.json")
	sigPath := filepath.Join(absOut, "index.json.sig")
	if err := writeFileSynced(idxPath, canonBytes, 0o644); err != nil {
		return BuildResult{}, err
	}
	if err := writeFileSynced(sigPath, []byte(sigHex+"\n"), 0o644); err != nil {
		return BuildResult{}, err
	}
	return BuildResult{
		IndexPath:   idxPath,
		SigPath:     sigPath,
		Sequence:    cfg.Sequence,
		SkillsCount: len(entries),
		HubPubHex:   hex.EncodeToString(hubPub),
		Fingerprint: client.KeyFingerprint(hubPub),
	}, nil
}

func buildSkillEntry(absOut, bundlePath string, authorKeys []ed25519.PublicKey) (client.SkillEntry, error) {
	bundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		return client.SkillEntry{}, err
	}
	manifest, _, wasmBytes, err := client.ReadBundleBytes(bundleBytes)
	if err != nil {
		return client.SkillEntry{}, err
	}
	if err := client.ValidateManifestBasic(manifest); err != nil {
		return client.SkillEntry{}, err
	}
	matchedAuthor, err := matchVerifiedAuthor(authorKeys, manifest, wasmBytes)
	if err != nil {
		return client.SkillEntry{}, err
	}

	relOS, err := filepath.Rel(absOut, bundlePath)
	if err != nil {
		return client.SkillEntry{}, err
	}
	relURI, err := client.ValidateRelativeURI(filepath.ToSlash(relOS))
	if err != nil {
		return client.SkillEntry{}, fmt.Errorf("bundle must reside inside --out-dir: %w", err)
	}

	meta := loadSidecarMeta(bundlePath, manifest)
	bundleSum := sha256.Sum256(bundleBytes)
	return client.SkillEntry{
		Name:            manifest.Name,
		Version:         manifest.Version,
		TrustTier:       manifest.TrustTier,
		Mode:            meta.Mode,
		Category:        meta.Category,
		Description:     meta.Description,
		Tags:            meta.Tags,
		AuthorPubKey:    hex.EncodeToString(matchedAuthor),
		BundleSHA256:    hex.EncodeToString(bundleSum[:]),
		BundleSizeBytes: int64(len(bundleBytes)),
		URI:             relURI,
		Permissions:     client.ExtractPermissions(manifest),
	}, nil
}

func matchVerifiedAuthor(keys []ed25519.PublicKey, manifest client.SkillManifest, wasmBytes []byte) (ed25519.PublicKey, error) {
	for _, pub := range keys {
		if err := client.VerifyManifestSignature(pub, manifest, wasmBytes); err == nil {
			return pub, nil
		}
	}
	return nil, fmt.Errorf("internal manifest signature for %s@%s did not verify against any loaded author public key", manifest.Name, manifest.Version)
}

func loadSidecarMeta(bundlePath string, m client.SkillManifest) packageMetaSidecar {
	out := packageMetaSidecar{
		Mode:        inferDefaultMode(m),
		Category:    "security",
		Description: m.Description,
	}
	candidates := []string{
		filepath.Join(filepath.Dir(filepath.Dir(bundlePath)), "meta.json"),
		filepath.Join(filepath.Dir(bundlePath), "meta.json"),
	}
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var sc packageMetaSidecar
		if json.Unmarshal(raw, &sc) == nil {
			if sc.Mode == client.ModeReadOnly || sc.Mode == client.ModeMutating {
				out.Mode = sc.Mode
			}
			if strings.TrimSpace(sc.Category) != "" {
				out.Category = strings.TrimSpace(sc.Category)
			}
			if strings.TrimSpace(sc.Description) != "" {
				out.Description = strings.TrimSpace(sc.Description)
			}
			if len(sc.Tags) > 0 {
				out.Tags = sc.Tags
			}
		}
	}
	return out
}

func inferDefaultMode(m client.SkillManifest) string {
	if len(m.SecretRefs) == 0 && (m.Network.Mode == "" || m.Network.Mode == client.NetworkModeNone || m.Network.AllowTCPProbe) {
		return client.ModeReadOnly
	}
	return client.ModeMutating
}

// VerifyRegistry audits index.json.sig, canonical JCS encoding, and every
// referenced .vxpkg bundle's SHA-256 and internal author Ed25519 signature offline.
func VerifyRegistry(registryDir, pubKeySpec string) (VerifyResult, error) {
	pub, err := client.LoadPublicKey(pubKeySpec)
	if err != nil {
		return VerifyResult{}, err
	}
	absReg, err := filepath.Abs(registryDir)
	if err != nil {
		return VerifyResult{}, err
	}
	idxBytes, err := os.ReadFile(filepath.Join(absReg, "index.json"))
	if err != nil {
		return VerifyResult{}, fmt.Errorf("read index.json: %w", err)
	}
	sigBytes, err := os.ReadFile(filepath.Join(absReg, "index.json.sig"))
	if err != nil {
		return VerifyResult{}, fmt.Errorf("read index.json.sig: %w", err)
	}
	idx, err := client.VerifyIndexSignature(idxBytes, sigBytes, []ed25519.PublicKey{pub})
	if err != nil {
		return VerifyResult{}, err
	}
	for _, sk := range idx.Skills {
		cleanURI, err := client.ValidateRelativeURI(sk.URI)
		if err != nil {
			return VerifyResult{}, err
		}
		bundleBytes, err := os.ReadFile(filepath.Join(absReg, filepath.FromSlash(cleanURI)))
		if err != nil {
			return VerifyResult{}, fmt.Errorf("read referenced bundle %s: %w", cleanURI, err)
		}
		if _, err := client.VerifyBundleIntegrity(sk, bundleBytes, nil); err != nil {
			return VerifyResult{}, fmt.Errorf("verify %s@%s: %w", sk.Name, sk.Version, err)
		}
	}
	return VerifyResult{
		Valid:          true,
		Sequence:       idx.Sequence,
		GeneratedAt:    idx.GeneratedAt,
		SkillsVerified: len(idx.Skills),
		HubFingerprint: client.KeyFingerprint(pub),
	}, nil
}
