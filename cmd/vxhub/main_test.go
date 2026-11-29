package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/hub/client"
)

func createSignedVXPKG(t *testing.T, authorPriv ed25519.PrivateKey, name, ver, tier string) []byte {
	t.Helper()
	wasm := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	sum := sha256.Sum256(wasm)
	m := client.SkillManifest{
		Name:         name,
		Version:      ver,
		Description:  "Reference skill",
		TenantID:     "default",
		VerticalID:   "vraxter-sentinel",
		TrustTier:    tier,
		WasmSHA256:   hex.EncodeToString(sum[:]),
		InputSchema:  json.RawMessage(`{"type":"object"}`),
		OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: client.ResourceLimits{
			MaxFuel: 1000000, MaxMemoryPages: 64, Timeout: int64(5 * time.Second),
			MaxDiskBytes: 1 << 20, MaxFiles: 16, MaxFileBytes: 256 << 10,
			MaxStdoutBytes: 64 << 10, MaxStderrBytes: 16 << 10,
		},
		Network: client.NetworkPolicy{Mode: client.NetworkModeAllowlist, AllowedPorts: []uint16{443}, AllowTCPProbe: true},
	}
	payload, err := client.CanonicalManifestSigningBytes(m)
	if err != nil {
		t.Fatal(err)
	}
	m.Signature = hex.EncodeToString(ed25519.Sign(authorPriv, payload))
	rawManifest, _ := json.MarshalIndent(m, "", "  ")

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range []struct {
		n string
		d []byte
	}{{"manifest.json", rawManifest}, {"skill.wasm", wasm}} {
		_ = tw.WriteHeader(&tar.Header{Name: e.n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(e.d))})
		_, _ = tw.Write(e.d)
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestVXHubKeygenBuildVerifyAndServe(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	regDir := filepath.Join(tmp, "registry")
	pkgsDir := filepath.Join(regDir, "packages")
	authorsDir := filepath.Join(regDir, "keys", "authors")
	webDir := filepath.Join(tmp, "web-dist")

	hubPrivPath := filepath.Join(tmp, "hub.key")
	hubPubPath := filepath.Join(regDir, "keys", "hub-root.pub")
	authorPrivPath := filepath.Join(tmp, "author.key")
	authorPubPath := filepath.Join(authorsDir, "official.pub")

	var stdout, stderr bytes.Buffer
	// 1. Keygen hub + author
	if err := run(ctx, []string{"keygen", "--out-priv", hubPrivPath, "--out-pub", hubPubPath}, &stdout, &stderr); err != nil {
		t.Fatalf("hub keygen failed: %v", err)
	}
	if err := run(ctx, []string{"keygen", "--out-priv", authorPrivPath, "--out-pub", authorPubPath}, &stdout, &stderr); err != nil {
		t.Fatalf("author keygen failed: %v", err)
	}
	authorPriv, err := LoadPrivateKey(authorPrivPath)
	if err != nil {
		t.Fatal(err)
	}

	// Write 2 versions + meta.json sidecar
	for _, ver := range []string{"1.1.0", "1.0.0"} {
		b := createSignedVXPKG(t, authorPriv, "tls-cert-audit", ver, client.TrustTierCorporate)
		dst := filepath.Join(pkgsDir, "tls-cert-audit", ver, "tls-cert-audit-"+ver+".vxpkg")
		if err := writeFileSynced(dst, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	metaPath := filepath.Join(pkgsDir, "tls-cert-audit", "meta.json")
	_ = writeFileSynced(metaPath, []byte(`{"mode":"read-only","category":"compliance","tags":["tls","x509"]}`), 0o644)

	// 2. Build signed registry
	stdout.Reset()
	if err := run(ctx, []string{
		"build", "--packages-dir", pkgsDir, "--key", hubPrivPath, "--sequence", "3", "--out-dir", regDir,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("vxhub build failed: %v", err)
	}
	if !strings.Contains(stdout.String(), `"skills_count": 2`) {
		t.Fatalf("unexpected build output: %s", stdout.String())
	}

	// 3. Verify offline
	stdout.Reset()
	if err := run(ctx, []string{"verify", "--registry", regDir, "--pubkey", hubPubPath}, &stdout, &stderr); err != nil {
		t.Fatalf("vxhub verify failed: %v", err)
	}
	if !strings.Contains(stdout.String(), `"valid": true`) {
		t.Fatalf("unexpected verify output: %s", stdout.String())
	}

	// 4. Read-only Mirror Handler (registry + static web + security checks)
	_ = writeFileSynced(filepath.Join(webDir, "index.html"), []byte("<html>Vraxter Hub</html>"), 0o644)
	_ = writeFileSynced(filepath.Join(webDir, "app.css"), []byte("body{}"), 0o644)
	_ = writeFileSynced(filepath.Join(webDir, "app.js"), []byte("console.log(1)"), 0o644)
	_ = writeFileSynced(filepath.Join(webDir, "logo.svg"), []byte("<svg/>"), 0o644)
	_ = writeFileSynced(filepath.Join(webDir, "skills", "tls-cert-audit", "index.html"), []byte("<html>Skill</html>"), 0o644)
	_ = writeFileSynced(filepath.Join(regDir, "secret.key"), []byte("forbidden"), 0o600)

	handler, err := NewMirrorHandler(regDir, webDir)
	if err != nil {
		t.Fatalf("NewMirrorHandler: %v", err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()

	// Valid routes
	for _, tc := range []struct {
		path string
		ct   string
	}{
		{"/index.json", "application/json"},
		{"/index.json.sig", "text/plain"},
		{"/registry/index.json", "application/json"},
		{"/keys/hub-root.pub", "text/plain"},
		{"/packages/tls-cert-audit/1.0.0/tls-cert-audit-1.0.0.vxpkg", "application/vnd.vraxter.vxpkg+gzip"},
		{"/", "text/html"},
		{"/skills/tls-cert-audit", "text/html"},
		{"/app.css", "text/css"},
		{"/app.js", "application/javascript"},
		{"/logo.svg", "image/svg+xml"},
	} {
		resp, err := http.Get(ts.URL + tc.path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s status=%d want 200", tc.path, resp.StatusCode)
		}
		if !strings.Contains(resp.Header.Get("Content-Type"), tc.ct) {
			t.Errorf("GET %s Content-Type=%q want %q", tc.path, resp.Header.Get("Content-Type"), tc.ct)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Frame-Options") != "DENY" {
			t.Errorf("GET %s missing security headers", tc.path)
		}
	}

	// Blocked: POST (405), .key file (403), hidden file (403), missing (404), traversal (400/403)
	postResp, _ := http.Post(ts.URL+"/index.json", "application/json", nil)
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST expected 405, got %d", postResp.StatusCode)
	}
	_ = postResp.Body.Close()

	for _, bad := range []struct {
		p    string
		want int
	}{
		{"/registry/secret.key", http.StatusForbidden},
		{"/.hidden", http.StatusForbidden},
		{"/registry/does-not-exist.json", http.StatusNotFound},
	} {
		resp, _ := http.Get(ts.URL + bad.p)
		if resp.StatusCode != bad.want {
			t.Errorf("GET %s status=%d want %d", bad.p, resp.StatusCode, bad.want)
		}
		_ = resp.Body.Close()
	}

	// Direct ServeHTTP traversal check (bypasses Go client URL normalization)
	req := httptest.NewRequest(http.MethodGet, "http://mirror/registry/..%2fsecret.key", nil)
	req.URL.Path = "/registry/../secret.key"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("traversal expected 400, got %d", rec.Code)
	}

	// ServeMirror graceful shutdown via context cancellation
	serveCtx, cancel := context.WithCancel(ctx)
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	if err := run(serveCtx, []string{"serve", "--registry", regDir, "--web-dist", webDir, "--addr", "127.0.0.1:0"}, &stdout, &stderr); err != nil {
		t.Fatalf("ServeMirror graceful stop failed: %v", err)
	}
}

func TestVXHubNegativeCases(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	var out, errBuf bytes.Buffer

	for _, args := range [][]string{
		{},
		{"bogus"},
		{"keygen", "--out-priv", "", "--out-pub", ""},
		{"build", "--packages-dir", tmp, "--key", "", "--sequence", "1", "--out-dir", tmp},
		{"build", "--packages-dir", tmp, "--key", filepath.Join(tmp, "k"), "--sequence", "0", "--out-dir", tmp},
		{"verify", "--registry", tmp},
		{"verify", "--registry", tmp, "--pubkey", filepath.Join(tmp, "missing.pub")},
	} {
		if err := run(ctx, args, &out, &errBuf); err == nil {
			t.Errorf("expected error for args %v", args)
		}
	}

	// Key format loader negative & raw seed/priv positive checks
	seed := bytes.Repeat([]byte{0x22}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	seedPath := filepath.Join(tmp, "seed.bin")
	hexSeedPath := filepath.Join(tmp, "seed.hex")
	corruptPath := filepath.Join(tmp, "bad.key")
	_ = os.WriteFile(seedPath, seed, 0o600)
	_ = os.WriteFile(hexSeedPath, []byte(hex.EncodeToString(seed)), 0o600)
	badPriv := bytes.Clone(priv)
	badPriv[63] ^= 0xff
	_ = os.WriteFile(corruptPath, badPriv, 0o600)

	if k, err := LoadPrivateKey(seedPath); err != nil || !bytes.Equal(k, priv) {
		t.Fatalf("LoadPrivateKey raw seed failed: %v", err)
	}
	if k, err := LoadPrivateKey(hexSeedPath); err != nil || !bytes.Equal(k, priv) {
		t.Fatalf("LoadPrivateKey hex seed failed: %v", err)
	}
	if _, err := LoadPrivateKey(corruptPath); err == nil {
		t.Fatal("corrupt 64B priv key must fail")
	}
	shortPath := filepath.Join(tmp, "short.key")
	_ = os.WriteFile(shortPath, []byte("short"), 0o600)
	if _, err := LoadPrivateKey(shortPath); err == nil {
		t.Fatal("short key must fail")
	}

	// NewMirrorHandler errors
	if _, err := NewMirrorHandler("", ""); err == nil {
		t.Fatal("empty registry dir must fail")
	}
	if _, err := NewMirrorHandler(filepath.Join(tmp, "missing"), ""); err == nil {
		t.Fatal("missing registry dir must fail")
	}
	if _, err := NewMirrorHandler(tmp, filepath.Join(tmp, "missing-web")); err == nil {
		t.Fatal("missing web-dist dir must fail")
	}

	// inferDefaultMode mutating branch
	mut := client.SkillManifest{SecretRefs: []client.SecretBinding{{Ref: "SECRET"}}}
	if inferDefaultMode(mut) != client.ModeMutating {
		t.Fatal("expected mutating mode when SecretRefs present")
	}
}

func TestVXHubBuildVerifyAndMirrorNegativeBranches(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	hubPriv := filepath.Join(tmp, "hub.key")
	hubPub := filepath.Join(tmp, "hub.pub")
	if _, _, err := GenerateKeyPair(hubPriv, hubPub); err != nil {
		t.Fatal(err)
	}

	// Build with no author keys -> error
	emptyOut := filepath.Join(tmp, "empty-reg")
	emptyPkgs := filepath.Join(emptyOut, "packages")
	_ = os.MkdirAll(emptyPkgs, 0o755)
	if _, err := BuildRegistry(BuildConfig{PackagesDir: emptyPkgs, PrivKeyPath: hubPriv, Sequence: 1, OutDir: emptyOut}); err == nil {
		t.Fatal("BuildRegistry without author keys must fail")
	}

	// Build with explicit missing author keys dir -> error
	if _, err := BuildRegistry(BuildConfig{PackagesDir: emptyPkgs, AuthorKeysDir: filepath.Join(tmp, "nope"), PrivKeyPath: hubPriv, Sequence: 1, OutDir: emptyOut}); err == nil {
		t.Fatal("missing explicit author keys dir must fail")
	}

	// Build with author key present but 0 bundles -> error
	authorsDir := filepath.Join(emptyOut, "keys", "authors")
	otherPriv := filepath.Join(tmp, "other.key")
	otherPub := filepath.Join(authorsDir, "other.pub")
	_, _, _ = GenerateKeyPair(otherPriv, otherPub)
	if _, err := BuildRegistry(BuildConfig{PackagesDir: emptyPkgs, AuthorKeysDir: authorsDir, PrivKeyPath: hubPriv, Sequence: 1, OutDir: emptyOut}); err == nil {
		t.Fatal("BuildRegistry with 0 bundles must fail")
	}

	// Build with bundle signed by unknown author -> error
	untrustedPrivPath := filepath.Join(tmp, "u.key")
	untrustedPubPath := filepath.Join(tmp, "u.pub")
	_, _, _ = GenerateKeyPair(untrustedPrivPath, untrustedPubPath)
	uPriv, _ := LoadPrivateKey(untrustedPrivPath)
	badBundle := createSignedVXPKG(t, uPriv, "rogue", "1.0.0", client.TrustTierCorporate)
	_ = writeFileSynced(filepath.Join(emptyPkgs, "rogue", "1.0.0", "rogue-1.0.0.vxpkg"), badBundle, 0o644)
	if _, err := BuildRegistry(BuildConfig{PackagesDir: emptyPkgs, AuthorKeysDir: authorsDir, PrivKeyPath: hubPriv, Sequence: 1, OutDir: emptyOut}); err == nil {
		t.Fatal("BuildRegistry with untrusted author bundle must fail")
	}

	// Build validly, then tamper with bundle -> VerifyRegistry must fail
	goodPriv, _ := LoadPrivateKey(otherPriv)
	okReg := filepath.Join(tmp, "ok-reg")
	okPkgs := filepath.Join(okReg, "packages")
	okAuthors := filepath.Join(okReg, "keys", "authors")
	_ = writeFileSynced(filepath.Join(okAuthors, "a.pub"), func() []byte { b, _ := os.ReadFile(otherPub); return b }(), 0o644)
	b1 := createSignedVXPKG(t, goodPriv, "alpha", "1.0.0", client.TrustTierCorporate)
	b2 := createSignedVXPKG(t, goodPriv, "beta", "1.0.0", client.TrustTierCorporate)
	_ = writeFileSynced(filepath.Join(okPkgs, "beta", "1.0.0", "beta-1.0.0.vxpkg"), b2, 0o644)
	alphaPath := filepath.Join(okPkgs, "alpha", "1.0.0", "alpha-1.0.0.vxpkg")
	_ = writeFileSynced(alphaPath, b1, 0o644)

	if _, err := BuildRegistry(BuildConfig{PackagesDir: okPkgs, PrivKeyPath: hubPriv, Sequence: 1, OutDir: okReg}); err != nil {
		t.Fatalf("BuildRegistry valid failed: %v", err)
	}
	// Mirror without webDistDir returns 404 on /
	hNoWeb, err := NewMirrorHandler(okReg, "")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	hNoWeb.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://mirror/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 without web-dist, got %d", rec.Code)
	}

	// Tamper alpha bundle -> VerifyRegistry fails
	_ = writeFileSynced(alphaPath, append(b1, 0x00), 0o644)
	if _, err := VerifyRegistry(okReg, hubPub); err == nil {
		t.Fatal("VerifyRegistry must detect tampered bundle")
	}
	// Missing index.json.sig -> VerifyRegistry fails
	_ = os.Remove(filepath.Join(okReg, "index.json.sig"))
	if _, err := VerifyRegistry(okReg, hubPub); err == nil {
		t.Fatal("VerifyRegistry must fail without index.json.sig")
	}
	// Missing index.json -> VerifyRegistry fails
	_ = os.Remove(filepath.Join(okReg, "index.json"))
	if _, err := VerifyRegistry(okReg, hubPub); err == nil {
		t.Fatal("VerifyRegistry must fail without index.json")
	}
}
