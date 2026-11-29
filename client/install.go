package client

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// InstallAtomic stages <name>.manifest.json and <name>.wasm inside skillsDir,
// fsyncs both files to disk, and atomically renames them into final position
// ready for vraxterd --skills-dir.
func InstallAtomic(bundle VerifiedBundle, skillsDir string) (InstallResult, error) {
	name := strings.TrimSpace(bundle.Manifest.Name)
	if err := validateInstallName(name); err != nil {
		return InstallResult{}, err
	}
	if len(bundle.RawManifest) == 0 || len(bundle.WasmBytes) == 0 {
		return InstallResult{}, fmt.Errorf("%w: empty verified bundle payload", ErrBundleInvalid)
	}
	targetDir := strings.TrimSpace(skillsDir)
	if targetDir == "" {
		return InstallResult{}, fmt.Errorf("%w: skillsDir is required", ErrInvalidConfig)
	}
	absDir, err := filepath.Abs(targetDir)
	if err != nil {
		return InstallResult{}, fmt.Errorf("resolve skillsDir: %w", err)
	}
	if err := os.MkdirAll(absDir, 0o755); err != nil {
		return InstallResult{}, fmt.Errorf("create skillsDir: %w", err)
	}

	tmpManifest, err := writeTempSynced(absDir, "."+name+".manifest-*.tmp", bundle.RawManifest)
	if err != nil {
		return InstallResult{}, err
	}
	tmpWasm, err := writeTempSynced(absDir, "."+name+".wasm-*.tmp", bundle.WasmBytes)
	if err != nil {
		_ = os.Remove(tmpManifest)
		return InstallResult{}, err
	}

	finalManifest := filepath.Join(absDir, name+".manifest.json")
	finalWasm := filepath.Join(absDir, name+".wasm")

	// Rename wasm first, then manifest so a directory scan for *.manifest.json
	// never observes a manifest without its paired .wasm binary.
	if err := os.Rename(tmpWasm, finalWasm); err != nil {
		_ = os.Remove(tmpManifest)
		_ = os.Remove(tmpWasm)
		return InstallResult{}, fmt.Errorf("install wasm atomically: %w", err)
	}
	if err := os.Rename(tmpManifest, finalManifest); err != nil {
		_ = os.Remove(tmpManifest)
		return InstallResult{}, fmt.Errorf("install manifest atomically: %w", err)
	}

	return InstallResult{
		Name:         name,
		Version:      bundle.Manifest.Version,
		ManifestPath: finalManifest,
		WasmPath:     finalWasm,
		WasmSHA256:   bundle.Manifest.WasmSHA256,
		BundleSHA256: bundle.Entry.BundleSHA256,
		AuthorPubKey: bundle.Entry.AuthorPubKey,
	}, nil
}

func validateInstallName(name string) error {
	if name == "" || len(name) > 128 || strings.HasPrefix(name, ".") ||
		strings.Contains(name, "..") || strings.ContainsAny(name, `/\:`+"\x00") {
		return fmt.Errorf("%w: unsafe skill filename %q", ErrUnsafeURI, name)
	}
	for _, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.'
		if !ok {
			return fmt.Errorf("%w: disallowed character %q in skill name", ErrUnsafeURI, r)
		}
	}
	return nil
}

func writeTempSynced(dir, pattern string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", fmt.Errorf("create staging file: %w", err)
	}
	tmpPath := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}
	if err := f.Chmod(0o644); err != nil {
		cleanup()
		return "", fmt.Errorf("chmod staging file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return "", fmt.Errorf("write staging file: %w", err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return "", fmt.Errorf("fsync staging file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close staging file: %w", err)
	}
	return tmpPath, nil
}
