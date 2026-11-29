// Package client implements a zero-dependency Go client for Vraxter Hub's
// cryptographically signed skill registry, supporting hardened HTTPS and
// air-gapped file:// mirrors, Ed25519 verification, anti-rollback,
// anti-downgrade, and atomic installation into vraxterd --skills-dir.
package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// SchemaVersion is the supported Vraxter Hub index schema version.
	SchemaVersion = 1

	TrustTierCorporate = "corporate"
	TrustTierEphemeral = "ephemeral"

	ModeReadOnly = "read-only"
	ModeMutating = "mutating"

	NetworkModeNone      = "none"
	NetworkModeAllowlist = "allowlist"

	MaxWASMMemoryPages uint32 = 65536
)

// Typed sentinel errors for callers embedding github.com/vraxter/hub/client.
var (
	ErrInvalidConfig     = errors.New("vxhub/client: invalid client configuration")
	ErrInvalidIndex      = errors.New("vxhub/client: invalid registry index")
	ErrSignatureInvalid  = errors.New("vxhub/client: Ed25519 signature verification failed")
	ErrRollbackDetected  = errors.New("vxhub/client: catalog sequence rollback detected")
	ErrDowngradeDetected = errors.New("vxhub/client: skill version downgrade rejected")
	ErrHashMismatch      = errors.New("vxhub/client: SHA-256 digest mismatch")
	ErrUnsafeURI         = errors.New("vxhub/client: unsafe or non-relative URI rejected")
	ErrSkillNotFound     = errors.New("vxhub/client: skill or version not found")
	ErrUntrustedAuthor   = errors.New("vxhub/client: author public key not in PinnedAuthorKeys")
	ErrBundleInvalid     = errors.New("vxhub/client: invalid .vxpkg bundle")
	ErrTransportPolicy   = errors.New("vxhub/client: transport security policy violation")
)

// Index is the top-level RFC 8785 (JCS) signed catalog document (registry/index.json).
type Index struct {
	SchemaVersion int          `json:"schema_version"`
	GeneratedAt   string       `json:"generated_at"`
	Sequence      uint64       `json:"sequence"`
	Skills        []SkillEntry `json:"skills"`
}

// SkillEntry describes one signed skill release in registry/index.json.
type SkillEntry struct {
	Name            string      `json:"name"`
	Version         string      `json:"version"`
	TrustTier       string      `json:"trust_tier"`
	Mode            string      `json:"mode"`
	Category        string      `json:"category"`
	Description     string      `json:"description,omitempty"`
	Tags            []string    `json:"tags,omitempty"`
	AuthorPubKey    string      `json:"author_pubkey"`
	BundleSHA256    string      `json:"bundle_sha256"`
	BundleSizeBytes int64       `json:"bundle_size_bytes"`
	URI             string      `json:"uri"`
	Permissions     Permissions `json:"permissions"`
}

// Permissions exposes a transparent summary extracted directly from the
// internal SkillManifest inside the signed .vxpkg archive.
type Permissions struct {
	NetworkMode    string   `json:"network_mode"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
	AllowedCIDRs   []string `json:"allowed_cidrs,omitempty"`
	AllowedPorts   []uint16 `json:"allowed_ports,omitempty"`
	AllowTCPProbe  bool     `json:"allow_tcp_probe,omitempty"`
	MaxFuel        uint64   `json:"max_fuel"`
	MaxMemoryPages uint32   `json:"max_memory_pages"`
	TimeoutNS      int64    `json:"timeout_ns"`
	MaxDiskBytes   int64    `json:"max_disk_bytes"`
	MaxFiles       int      `json:"max_files"`
	MaxFileBytes   int64    `json:"max_file_bytes"`
	MaxStdoutBytes int64    `json:"max_stdout_bytes"`
	MaxStderrBytes int64    `json:"max_stderr_bytes"`
	SecretHeaders  []string `json:"secret_headers,omitempty"`
}

// ResourceLimits mirrors vraxter-core/pkg/kernel.ResourceLimits in JSON.
type ResourceLimits struct {
	MaxFuel        uint64 `json:"max_fuel"`
	MaxMemoryPages uint32 `json:"max_memory_pages"`
	Timeout        int64  `json:"timeout"`
	MaxDiskBytes   int64  `json:"max_disk_bytes"`
	MaxFiles       int    `json:"max_files"`
	MaxFileBytes   int64  `json:"max_file_bytes"`
	MaxStdoutBytes int64  `json:"max_stdout_bytes"`
	MaxStderrBytes int64  `json:"max_stderr_bytes"`
}

// NetworkPolicy mirrors vraxter-core/pkg/kernel.NetworkPolicy in JSON.
type NetworkPolicy struct {
	Mode             string   `json:"mode"`
	AllowedDomains   []string `json:"allowed_domains,omitempty"`
	AllowedCIDRs     []string `json:"allowed_cidrs,omitempty"`
	AllowedPorts     []uint16 `json:"allowed_ports,omitempty"`
	MaxRequestBytes  int64    `json:"max_request_bytes,omitempty"`
	MaxResponseBytes int64    `json:"max_response_bytes,omitempty"`
	AllowTCPProbe    bool     `json:"allow_tcp_probe,omitempty"`
}

// SecretBinding mirrors vraxter-core/pkg/kernel.SecretBinding in JSON.
type SecretBinding struct {
	Ref              string   `json:"ref"`
	AllowedDomains   []string `json:"allowed_domains,omitempty"`
	AllowGuestMemory bool     `json:"allow_guest_memory,omitempty"`
}

// SkillManifest mirrors vraxter-core/pkg/kernel.SkillManifest byte-for-byte in JSON.
type SkillManifest struct {
	Name           string          `json:"name"`
	Version        string          `json:"version"`
	Description    string          `json:"description,omitempty"`
	TenantID       string          `json:"tenant_id"`
	VerticalID     string          `json:"vertical_id"`
	TrustTier      string          `json:"trust_tier"`
	WasmSHA256     string          `json:"wasm_sha256"`
	Signature      string          `json:"signature"`
	SigningKeyID   string          `json:"signing_key_id,omitempty"`
	InputSchema    json.RawMessage `json:"input_schema"`
	OutputSchema   json.RawMessage `json:"output_schema"`
	Limits         ResourceLimits  `json:"limits"`
	Network        NetworkPolicy   `json:"network"`
	SecretRefs     []SecretBinding `json:"secret_refs,omitempty"`
	AllowedImports []string        `json:"allowed_imports,omitempty"`
}

// Normalize matches vraxter-core's SkillManifest.Normalize().
func (m *SkillManifest) Normalize() {
	m.Name = strings.TrimSpace(m.Name)
	m.Version = strings.TrimSpace(m.Version)
	m.TenantID = strings.TrimSpace(m.TenantID)
	if m.TenantID == "" {
		m.TenantID = "default"
	}
	m.VerticalID = strings.TrimSpace(m.VerticalID)
	m.TrustTier = strings.TrimSpace(m.TrustTier)
	m.WasmSHA256 = strings.ToLower(strings.TrimSpace(m.WasmSHA256))
}

// VerifiedBundle holds a cryptographically verified .vxpkg payload and its unpacked parts.
type VerifiedBundle struct {
	Entry       SkillEntry
	Manifest    SkillManifest
	RawManifest []byte
	WasmBytes   []byte
	BundleBytes []byte
}

// SearchFilter narrows catalog search results.
type SearchFilter struct {
	Query     string
	Category  string
	TrustTier string
	Mode      string
	Tag       string
}

// InstallResult reports the atomic installation paths and verified digests.
type InstallResult struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	ManifestPath string `json:"manifest_path"`
	WasmPath     string `json:"wasm_path"`
	WasmSHA256   string `json:"wasm_sha256"`
	BundleSHA256 string `json:"bundle_sha256"`
	AuthorPubKey string `json:"author_pubkey"`
}

// SemVer represents a strict Semantic Versioning 2.0.0 version (MAJOR.MINOR.PATCH[-PRERELEASE]).
type SemVer struct {
	Major      uint64
	Minor      uint64
	Patch      uint64
	Prerelease string
}

// ParseSemVer strictly parses MAJOR.MINOR.PATCH with optional -prerelease / +build.
func ParseSemVer(raw string) (SemVer, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "v") {
		return SemVer{}, fmt.Errorf("invalid SemVer %q (must be MAJOR.MINOR.PATCH without leading 'v')", raw)
	}
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		if idx == len(s)-1 {
			return SemVer{}, fmt.Errorf("empty build metadata in SemVer %q", raw)
		}
		s = s[:idx]
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		if pre == "" {
			return SemVer{}, fmt.Errorf("empty prerelease in SemVer %q", raw)
		}
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return SemVer{}, fmt.Errorf("invalid SemVer %q", raw)
	}
	nums := make([]uint64, 3)
	for i, p := range parts {
		if p == "" || (len(p) > 1 && p[0] == '0') {
			return SemVer{}, fmt.Errorf("invalid SemVer numeric component %q in %q", p, raw)
		}
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return SemVer{}, fmt.Errorf("invalid SemVer %q: %w", raw, err)
		}
		nums[i] = n
	}
	return SemVer{Major: nums[0], Minor: nums[1], Patch: nums[2], Prerelease: pre}, nil
}

// CompareSemVer returns -1 if a < b, 0 if a == b, and +1 if a > b per SemVer 2.0.0.
func CompareSemVer(a, b SemVer) int {
	if a.Major != b.Major {
		return cmpU64(a.Major, b.Major)
	}
	if a.Minor != b.Minor {
		return cmpU64(a.Minor, b.Minor)
	}
	if a.Patch != b.Patch {
		return cmpU64(a.Patch, b.Patch)
	}
	switch {
	case a.Prerelease == b.Prerelease:
		return 0
	case a.Prerelease == "":
		return 1
	case b.Prerelease == "":
		return -1
	default:
		return strings.Compare(a.Prerelease, b.Prerelease)
	}
}

func cmpU64(a, b uint64) int {
	if a < b {
		return -1
	}
	return 1
}
