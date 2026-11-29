package client

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
)

const (
	bundleManifestEntry = "manifest.json"
	bundleWasmEntry     = "skill.wasm"
	maxManifestBytes    = 2 << 20  // 2 MiB
	maxWasmBundleBytes  = 64 << 20 // 64 MiB
)

// ReadBundleBytes safely unpacks a .vxpkg tar.gz archive in memory, rejecting
// decompression bombs, symlinks, path traversal, duplicates, and extra entries.
func ReadBundleBytes(bundleBytes []byte) (SkillManifest, []byte, []byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(bundleBytes))
	if err != nil {
		return SkillManifest{}, nil, nil, fmt.Errorf("%w: invalid gzip stream: %v", ErrBundleInvalid, err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var manifestBytes, wasmBytes []byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return SkillManifest{}, nil, nil, fmt.Errorf("%w: corrupt tar stream: %v", ErrBundleInvalid, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			return SkillManifest{}, nil, nil, fmt.Errorf("%w: non-regular entry %q rejected", ErrBundleInvalid, hdr.Name)
		}
		switch hdr.Name {
		case bundleManifestEntry:
			if manifestBytes != nil {
				return SkillManifest{}, nil, nil, fmt.Errorf("%w: duplicate manifest.json", ErrBundleInvalid)
			}
			manifestBytes, err = readBoundedEntry(tr, maxManifestBytes, bundleManifestEntry)
			if err != nil {
				return SkillManifest{}, nil, nil, err
			}
		case bundleWasmEntry:
			if wasmBytes != nil {
				return SkillManifest{}, nil, nil, fmt.Errorf("%w: duplicate skill.wasm", ErrBundleInvalid)
			}
			wasmBytes, err = readBoundedEntry(tr, maxWasmBundleBytes, bundleWasmEntry)
			if err != nil {
				return SkillManifest{}, nil, nil, err
			}
		default:
			return SkillManifest{}, nil, nil, fmt.Errorf("%w: unexpected tar entry %q", ErrBundleInvalid, hdr.Name)
		}
	}
	if len(manifestBytes) == 0 || len(wasmBytes) == 0 {
		return SkillManifest{}, nil, nil, fmt.Errorf("%w: bundle must contain manifest.json and skill.wasm", ErrBundleInvalid)
	}
	var m SkillManifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return SkillManifest{}, nil, nil, fmt.Errorf("%w: parse manifest.json: %v", ErrBundleInvalid, err)
	}
	m.Normalize()
	return m, manifestBytes, wasmBytes, nil
}

func readBoundedEntry(r io.Reader, limit int64, name string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrBundleInvalid, name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: entry %s exceeds %d byte cap", ErrBundleInvalid, name, limit)
	}
	return data, nil
}

// ValidateManifestBasic verifies required vraxter-core v1.0.0 manifest invariants.
func ValidateManifestBasic(m SkillManifest) error {
	m.Normalize()
	if m.Name == "" || m.Version == "" {
		return fmt.Errorf("%w: manifest name and version required", ErrBundleInvalid)
	}
	if _, err := ParseSemVer(m.Version); err != nil {
		return fmt.Errorf("%w: %v", ErrBundleInvalid, err)
	}
	if m.TrustTier != TrustTierCorporate && m.TrustTier != TrustTierEphemeral {
		return fmt.Errorf("%w: invalid trust_tier %q", ErrBundleInvalid, m.TrustTier)
	}
	if len(m.WasmSHA256) != 64 || strings.TrimSpace(m.Signature) == "" {
		return fmt.Errorf("%w: signed wasm_sha256 and signature required", ErrBundleInvalid)
	}
	if len(m.InputSchema) == 0 || !json.Valid(m.InputSchema) || len(m.OutputSchema) == 0 || !json.Valid(m.OutputSchema) {
		return fmt.Errorf("%w: valid input_schema and output_schema required", ErrBundleInvalid)
	}
	l := m.Limits
	if l.MaxFuel == 0 || l.MaxMemoryPages == 0 || l.Timeout <= 0 ||
		l.MaxDiskBytes <= 0 || l.MaxFiles <= 0 || l.MaxFileBytes <= 0 ||
		l.MaxStdoutBytes <= 0 || l.MaxStderrBytes <= 0 {
		return fmt.Errorf("%w: all 8 resource limits must be strictly positive", ErrBundleInvalid)
	}
	if l.MaxMemoryPages > MaxWASMMemoryPages {
		return fmt.Errorf("%w: max_memory_pages exceeds %d", ErrBundleInvalid, MaxWASMMemoryPages)
	}
	if l.MaxFuel > math.MaxInt64 {
		return fmt.Errorf("%w: max_fuel exceeds int64 ceiling", ErrBundleInvalid)
	}
	if l.MaxFileBytes > l.MaxDiskBytes {
		return fmt.Errorf("%w: max_file_bytes exceeds max_disk_bytes", ErrBundleInvalid)
	}
	return nil
}

// ExtractPermissions builds the auditable Permissions summary directly from SkillManifest.
func ExtractPermissions(m SkillManifest) Permissions {
	mode := strings.TrimSpace(m.Network.Mode)
	if mode == "" {
		mode = NetworkModeNone
	}
	secrets := make([]string, 0, len(m.SecretRefs))
	for _, s := range m.SecretRefs {
		if ref := strings.TrimSpace(s.Ref); ref != "" {
			secrets = append(secrets, ref)
		}
	}
	sort.Strings(secrets)

	domains := append([]string(nil), m.Network.AllowedDomains...)
	sort.Strings(domains)
	cidrs := append([]string(nil), m.Network.AllowedCIDRs...)
	sort.Strings(cidrs)
	ports := append([]uint16(nil), m.Network.AllowedPorts...)
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })

	return Permissions{
		NetworkMode:    mode,
		AllowedDomains: domains,
		AllowedCIDRs:   cidrs,
		AllowedPorts:   ports,
		AllowTCPProbe:  m.Network.AllowTCPProbe,
		MaxFuel:        m.Limits.MaxFuel,
		MaxMemoryPages: m.Limits.MaxMemoryPages,
		TimeoutNS:      m.Limits.Timeout,
		MaxDiskBytes:   m.Limits.MaxDiskBytes,
		MaxFiles:       m.Limits.MaxFiles,
		MaxFileBytes:   m.Limits.MaxFileBytes,
		MaxStdoutBytes: m.Limits.MaxStdoutBytes,
		MaxStderrBytes: m.Limits.MaxStderrBytes,
		SecretHeaders:  secrets,
	}
}
