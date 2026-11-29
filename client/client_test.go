package client_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/hub/client"
)

func buildSignedTestBundle(t *testing.T, authorPriv ed25519.PrivateKey, name, version, tier string) ([]byte, client.SkillManifest) {
	t.Helper()
	wasm := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	sum := sha256.Sum256(wasm)
	m := client.SkillManifest{
		Name:         name,
		Version:      version,
		Description:  "Test read-only compliance skill",
		TenantID:     "default",
		VerticalID:   "vraxter-sentinel",
		TrustTier:    tier,
		WasmSHA256:   hex.EncodeToString(sum[:]),
		SigningKeyID: client.KeyFingerprint(authorPriv.Public().(ed25519.PublicKey)),
		InputSchema:  json.RawMessage(`{"type":"object"}`),
		OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: client.ResourceLimits{
			MaxFuel: 1000000, MaxMemoryPages: 64, Timeout: int64(5 * time.Second),
			MaxDiskBytes: 1 << 20, MaxFiles: 16, MaxFileBytes: 256 << 10,
			MaxStdoutBytes: 64 << 10, MaxStderrBytes: 16 << 10,
		},
		Network:    client.NetworkPolicy{Mode: client.NetworkModeAllowlist, AllowedPorts: []uint16{443}, AllowTCPProbe: true},
		SecretRefs: []client.SecretBinding{{Ref: "API_TOKEN"}},
	}
	payload, err := client.CanonicalManifestSigningBytes(m)
	if err != nil {
		t.Fatal(err)
	}
	m.Signature = hex.EncodeToString(ed25519.Sign(authorPriv, payload))
	rawManifest, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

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
	return buf.Bytes(), m
}

func buildTestRegistryDir(t *testing.T, seq uint64) (regDir string, hubPub, authorPub ed25519.PublicKey, hubPriv ed25519.PrivateKey) {
	t.Helper()
	regDir = t.TempDir()
	var authorPriv ed25519.PrivateKey
	hubPub, hubPriv, _ = ed25519.GenerateKey(rand.Reader)
	authorPub, authorPriv, _ = ed25519.GenerateKey(rand.Reader)

	b1, m1 := buildSignedTestBundle(t, authorPriv, "tls-cert-audit", "1.0.0", client.TrustTierCorporate)
	b2, m2 := buildSignedTestBundle(t, authorPriv, "tls-cert-audit", "1.2.0", client.TrustTierCorporate)

	writeBundle := func(name, ver string, data []byte, m client.SkillManifest) client.SkillEntry {
		rel := "packages/" + name + "/" + ver + "/" + name + "-" + ver + ".vxpkg"
		full := filepath.Join(regDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(data)
		return client.SkillEntry{
			Name:            name,
			Version:         ver,
			TrustTier:       m.TrustTier,
			Mode:            client.ModeReadOnly,
			Category:        "compliance",
			Description:     m.Description,
			Tags:            []string{"tls", "x509", "audit"},
			AuthorPubKey:    hex.EncodeToString(authorPub),
			BundleSHA256:    hex.EncodeToString(h[:]),
			BundleSizeBytes: int64(len(data)),
			URI:             rel,
			Permissions:     client.ExtractPermissions(m),
		}
	}

	idx := client.Index{
		SchemaVersion: client.SchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Sequence:      seq,
		Skills: []client.SkillEntry{
			writeBundle("tls-cert-audit", "1.0.0", b1, m1),
			writeBundle("tls-cert-audit", "1.2.0", b2, m2),
		},
	}
	canon, err := client.CanonicalMarshal(idx)
	if err != nil {
		t.Fatal(err)
	}
	sigHex := hex.EncodeToString(ed25519.Sign(hubPriv, canon))
	_ = os.WriteFile(filepath.Join(regDir, "index.json"), canon, 0o644)
	_ = os.WriteFile(filepath.Join(regDir, "index.json.sig"), []byte(sigHex+"\n"), 0o644)
	return regDir, hubPub, authorPub, hubPriv
}

func fileURL(dir string) string {
	slash := filepath.ToSlash(dir)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	return "file://" + slash
}

func TestE2EHTTPSAndFileMirrorInstall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	regDir, hubPub, authorPub, _ := buildTestRegistryDir(t, 5)

	// 1. Online HTTPS via httptest.NewTLSServer
	srv := httptest.NewTLSServer(http.FileServer(http.Dir(regDir)))
	t.Cleanup(srv.Close)

	httpsCli, err := client.New(client.Config{
		RegistryURL:      srv.URL,
		PinnedHubKeys:    []ed25519.PublicKey{hubPub},
		PinnedAuthorKeys: []ed25519.PublicKey{authorPub},
		LastSeenSequence: 5,
		TLSConfig:        srv.Client().Transport.(*http.Transport).TLSClientConfig,
	})
	if err != nil {
		t.Fatalf("New HTTPS client: %v", err)
	}

	found, err := httpsCli.Search(ctx, client.SearchFilter{
		Query: "tls", Category: "compliance", TrustTier: "corporate", Mode: "read-only", Tag: "x509",
	})
	if err != nil || len(found) != 2 {
		t.Fatalf("Search unexpected: len=%d err=%v", len(found), err)
	}
	if httpsCli.LastSeenSequence() != 5 {
		t.Fatalf("expected LastSeenSequence=5, got %d", httpsCli.LastSeenSequence())
	}

	// Resolve latest -> 1.2.0
	latest, err := httpsCli.Resolve(ctx, "tls-cert-audit", "latest")
	if err != nil || latest.Version != "1.2.0" {
		t.Fatalf("Resolve latest got %+v err=%v", latest, err)
	}

	// Anti-downgrade blocks 1.0.0 when 1.2.0 is installed
	if _, err := httpsCli.FetchAndVerify(ctx, "tls-cert-audit", "1.0.0", "1.2.0"); !errors.Is(err, client.ErrDowngradeDetected) {
		t.Fatalf("expected ErrDowngradeDetected, got %v", err)
	}

	// Full InstallFromHub over HTTPS into clean --skills-dir
	httpsSkillsDir := filepath.Join(t.TempDir(), "skills-https")
	res, err := httpsCli.InstallFromHub(ctx, "tls-cert-audit", "1.2.0", "1.0.0", httpsSkillsDir)
	if err != nil {
		t.Fatalf("InstallFromHub HTTPS failed: %v", err)
	}
	if _, err := os.Stat(res.ManifestPath); err != nil {
		t.Fatalf("manifest missing: %v", err)
	}
	if _, err := os.Stat(res.WasmPath); err != nil {
		t.Fatalf("wasm missing: %v", err)
	}

	// 2. Air-gap file:// mirror install
	fileCli, err := client.New(client.Config{
		RegistryURL:   fileURL(regDir),
		PinnedHubKeys: []ed25519.PublicKey{hubPub},
	})
	if err != nil {
		t.Fatalf("New file:// client: %v", err)
	}
	fileSkillsDir := filepath.Join(t.TempDir(), "skills-file")
	res2, err := fileCli.InstallFromHub(ctx, "tls-cert-audit", "1.0.0", "", fileSkillsDir)
	if err != nil || res2.Version != "1.0.0" {
		t.Fatalf("InstallFromHub file:// failed: %+v err=%v", res2, err)
	}
}

func TestSecurityNegativeAndAdversarialCases(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	regDir, hubPub, _, hubPriv := buildTestRegistryDir(t, 2)

	// 1. Anti-rollback: client expects seq >= 3, registry has seq 2
	cliRB, _ := client.New(client.Config{
		RegistryURL: fileURL(regDir), PinnedHubKeys: []ed25519.PublicKey{hubPub}, LastSeenSequence: 3,
	})
	if _, err := cliRB.FetchIndex(ctx); !errors.Is(err, client.ErrRollbackDetected) {
		t.Fatalf("expected ErrRollbackDetected, got %v", err)
	}

	// 2. Wrong hub key fails signature verification
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	cliWrong, _ := client.New(client.Config{
		RegistryURL: fileURL(regDir), PinnedHubKeys: []ed25519.PublicKey{otherPub},
	})
	if _, err := cliWrong.FetchIndex(ctx); !errors.Is(err, client.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid, got %v", err)
	}

	// 3. Untrusted author key rejected when PinnedAuthorKeys set
	cliAuth, _ := client.New(client.Config{
		RegistryURL: fileURL(regDir), PinnedHubKeys: []ed25519.PublicKey{hubPub}, PinnedAuthorKeys: []ed25519.PublicKey{otherPub},
	})
	if _, err := cliAuth.FetchAndVerify(ctx, "tls-cert-audit", "1.0.0", ""); !errors.Is(err, client.ErrUntrustedAuthor) {
		t.Fatalf("expected ErrUntrustedAuthor, got %v", err)
	}

	// 4. Redirect downgrade to http:// and cross-host redirect blocked
	redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "index.json") {
			http.Redirect(w, r, "http://127.0.0.1/index.json", http.StatusFound)
			return
		}
		http.Redirect(w, r, "https://evil.example/index.json.sig", http.StatusFound)
	}))
	defer redirSrv.Close()
	cliRedir, _ := client.New(client.Config{
		RegistryURL: redirSrv.URL, PinnedHubKeys: []ed25519.PublicKey{hubPub},
		TLSConfig: redirSrv.Client().Transport.(*http.Transport).TLSClientConfig,
	})
	if _, err := cliRedir.FetchIndex(ctx); !errors.Is(err, client.ErrTransportPolicy) {
		t.Fatalf("expected ErrTransportPolicy on http downgrade redirect, got %v", err)
	}

	// Cross-host HTTPS redirect blocked
	crossSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/index.json", http.StatusFound)
	}))
	defer crossSrv.Close()
	cliCross, _ := client.New(client.Config{
		RegistryURL: crossSrv.URL, PinnedHubKeys: []ed25519.PublicKey{hubPub},
		TLSConfig: crossSrv.Client().Transport.(*http.Transport).TLSClientConfig,
	})
	if _, err := cliCross.FetchIndex(ctx); !errors.Is(err, client.ErrTransportPolicy) {
		t.Fatalf("expected ErrTransportPolicy on cross-host redirect, got %v", err)
	}

	// 5. Reject http:// scheme & bad config
	if _, err := client.New(client.Config{RegistryURL: "http://plain.local", PinnedHubKeys: []ed25519.PublicKey{hubPub}}); !errors.Is(err, client.ErrTransportPolicy) {
		t.Fatalf("expected ErrTransportPolicy on http://, got %v", err)
	}
	if _, err := client.New(client.Config{RegistryURL: "", PinnedHubKeys: []ed25519.PublicKey{hubPub}}); !errors.Is(err, client.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig on empty URL")
	}
	if _, err := client.New(client.Config{RegistryURL: "https://a.local"}); !errors.Is(err, client.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig without PinnedHubKeys")
	}

	// 6. Unsafe relative URIs & InstallAtomic unsafe names
	for _, bad := range []string{"", "/abs/path", "../escape.vxpkg", "a/../b.vxpkg", "a\\b.vxpkg", ".hidden/a", "a?x=1"} {
		if _, err := client.ValidateRelativeURI(bad); !errors.Is(err, client.ErrUnsafeURI) {
			t.Errorf("ValidateRelativeURI(%q) expected ErrUnsafeURI, got %v", bad, err)
		}
	}
	if _, err := client.InstallAtomic(client.VerifiedBundle{Manifest: client.SkillManifest{Name: "../evil"}, RawManifest: []byte("{}"), WasmBytes: []byte{1}}, t.TempDir()); !errors.Is(err, client.ErrUnsafeURI) {
		t.Fatalf("InstallAtomic traversal expected ErrUnsafeURI, got %v", err)
	}

	// 7. Tampered bundle SHA-256 mismatch
	idxBytes, _ := os.ReadFile(filepath.Join(regDir, "index.json"))
	sigBytes, _ := os.ReadFile(filepath.Join(regDir, "index.json.sig"))
	idx, err := client.VerifyIndexSignature(idxBytes, sigBytes, []ed25519.PublicKey{hubPub})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.VerifyBundleIntegrity(idx.Skills[0], []byte("tampered"), nil); !errors.Is(err, client.ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch on tampered bundle, got %v", err)
	}

	// 8. Non-canonical index.json rejected even if signed
	prettyIdx := append([]byte("  \n"), idxBytes...)
	prettySig := ed25519.Sign(hubPriv, prettyIdx)
	if _, err := client.VerifyIndexSignature(prettyIdx, prettySig, []ed25519.PublicKey{hubPub}); !errors.Is(err, client.ErrInvalidIndex) {
		t.Fatalf("non-canonical signed index must fail with ErrInvalidIndex, got %v", err)
	}

	// 9. SemVer, JCS, LoadPublicKey, and bundle edge cases
	v1, err := client.ParseSemVer("1.0.0-alpha.1+build.4")
	v2, err2 := client.ParseSemVer("1.0.0")
	if err != nil || err2 != nil || client.CompareSemVer(v1, v2) >= 0 {
		t.Fatalf("SemVer prerelease ordering failed: %v %v", err, err2)
	}
	for _, badVer := range []string{"", "v1.0.0", "1.0", "01.0.0", "1.0.0-", "1.0.0+"} {
		if _, err := client.ParseSemVer(badVer); err == nil {
			t.Errorf("expected SemVer error for %q", badVer)
		}
	}
	if _, err := client.CanonicalizeJSON([]byte(`{"b":9223372036854775807,"a":1e-8,"c":"x\n\t\b\f\r\"\\\u0001","d":[true,false,null,0,1e25]}`)); err != nil {
		t.Fatalf("JCS edge test failed: %v", err)
	}
	pubPath := filepath.Join(t.TempDir(), "hub.pub")
	_ = os.WriteFile(pubPath, []byte(hex.EncodeToString(hubPub)+"\n"), 0o644)
	if loaded, err := client.LoadPublicKey(pubPath); err != nil || !bytes.Equal(loaded, hubPub) {
		t.Fatalf("LoadPublicKey file failed: %v", err)
	}
	rawPubPath := filepath.Join(t.TempDir(), "raw.pub")
	_ = os.WriteFile(rawPubPath, hubPub, 0o644)
	if loaded, err := client.LoadPublicKey(rawPubPath); err != nil || !bytes.Equal(loaded, hubPub) {
		t.Fatalf("LoadPublicKey raw failed: %v", err)
	}
	if _, _, _, err := client.ReadBundleBytes([]byte("not-gzip")); !errors.Is(err, client.ErrBundleInvalid) {
		t.Fatalf("expected ErrBundleInvalid on bad gzip")
	}
	if err := client.ValidateManifestBasic(client.SkillManifest{Name: "a", Version: "1.0.0", TrustTier: "corporate", WasmSHA256: strings.Repeat("a", 64), Signature: "aa", InputSchema: json.RawMessage(`{}`), OutputSchema: json.RawMessage(`{}`), Limits: client.ResourceLimits{MaxFuel: uint64(math.MaxInt64) + 1, MaxMemoryPages: 1, Timeout: 1, MaxDiskBytes: 1, MaxFiles: 1, MaxFileBytes: 1, MaxStdoutBytes: 1, MaxStderrBytes: 1}}); !errors.Is(err, client.ErrBundleInvalid) {
		t.Fatalf("expected ErrBundleInvalid on >MaxInt64 fuel")
	}
}

func TestClientDeepNegativeCoverage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	regDir, hubPub, authorPub, _ := buildTestRegistryDir(t, 4)

	// 1. ValidateIndex negative cases
	baseEntry := client.SkillEntry{
		Name: "s1", Version: "1.0.0", TrustTier: client.TrustTierCorporate, Mode: client.ModeReadOnly,
		Category: "sec", AuthorPubKey: hex.EncodeToString(authorPub),
		BundleSHA256: strings.Repeat("a", 64), BundleSizeBytes: 10, URI: "packages/s1/1.0.0/s1.vxpkg",
	}
	goodIdx := client.Index{SchemaVersion: 1, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Sequence: 1, Skills: []client.SkillEntry{baseEntry}}
	if err := client.ValidateIndex(goodIdx); err != nil {
		t.Fatalf("goodIdx should pass: %v", err)
	}
	badIdxs := []client.Index{
		{SchemaVersion: 2, GeneratedAt: goodIdx.GeneratedAt, Sequence: 1},
		{SchemaVersion: 1, GeneratedAt: goodIdx.GeneratedAt, Sequence: 0},
		{SchemaVersion: 1, GeneratedAt: "not-rfc3339", Sequence: 1},
		{SchemaVersion: 1, GeneratedAt: goodIdx.GeneratedAt, Sequence: 1, Skills: []client.SkillEntry{baseEntry, baseEntry}},
		{SchemaVersion: 1, GeneratedAt: goodIdx.GeneratedAt, Sequence: 1, Skills: []client.SkillEntry{{Name: "bad/name", Version: "1.0.0"}}},
		{SchemaVersion: 1, GeneratedAt: goodIdx.GeneratedAt, Sequence: 1, Skills: []client.SkillEntry{{Name: "s1", Version: "v1"}}},
		{SchemaVersion: 1, GeneratedAt: goodIdx.GeneratedAt, Sequence: 1, Skills: []client.SkillEntry{{Name: "s1", Version: "1.0.0", TrustTier: "bad"}}},
		{SchemaVersion: 1, GeneratedAt: goodIdx.GeneratedAt, Sequence: 1, Skills: []client.SkillEntry{{Name: "s1", Version: "1.0.0", TrustTier: "corporate", Mode: "bad"}}},
		{SchemaVersion: 1, GeneratedAt: goodIdx.GeneratedAt, Sequence: 1, Skills: []client.SkillEntry{{Name: "s1", Version: "1.0.0", TrustTier: "corporate", Mode: "read-only", AuthorPubKey: "zz"}}},
		{SchemaVersion: 1, GeneratedAt: goodIdx.GeneratedAt, Sequence: 1, Skills: []client.SkillEntry{{Name: "s1", Version: "1.0.0", TrustTier: "corporate", Mode: "read-only", AuthorPubKey: baseEntry.AuthorPubKey, BundleSHA256: "short"}}},
		{SchemaVersion: 1, GeneratedAt: goodIdx.GeneratedAt, Sequence: 1, Skills: []client.SkillEntry{{Name: "s1", Version: "1.0.0", TrustTier: "corporate", Mode: "read-only", AuthorPubKey: baseEntry.AuthorPubKey, BundleSHA256: baseEntry.BundleSHA256, BundleSizeBytes: 1, URI: "../bad"}}},
	}
	for i, bi := range badIdxs {
		if err := client.ValidateIndex(bi); err == nil {
			t.Errorf("badIdxs[%d] should fail ValidateIndex", i)
		}
	}

	// 2. Search filter non-matches + Resolve not found + SemVer comparator branches
	fileCli, err := client.New(client.Config{RegistryURL: fileURL(regDir), PinnedHubKeys: []ed25519.PublicKey{hubPub}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []client.SearchFilter{
		{Category: "other"}, {TrustTier: "ephemeral"}, {Mode: "mutating"}, {Tag: "missing"}, {Query: "nomatch"},
	} {
		got, err := fileCli.Search(ctx, f)
		if err != nil || len(got) != 0 {
			t.Errorf("filter %+v expected 0 results, got %d err=%v", f, len(got), err)
		}
	}
	if _, err := fileCli.Resolve(ctx, "unknown-skill", "latest"); !errors.Is(err, client.ErrSkillNotFound) {
		t.Fatalf("expected ErrSkillNotFound, got %v", err)
	}
	if _, err := fileCli.Resolve(ctx, "tls-cert-audit", "9.9.9"); !errors.Is(err, client.ErrSkillNotFound) {
		t.Fatalf("expected ErrSkillNotFound for version, got %v", err)
	}
	sv1, _ := client.ParseSemVer("1.0.0")
	sv2, _ := client.ParseSemVer("2.0.0")
	sv11, _ := client.ParseSemVer("1.1.0")
	sv101, _ := client.ParseSemVer("1.0.1")
	svPreA, _ := client.ParseSemVer("1.0.0-alpha")
	svPreB, _ := client.ParseSemVer("1.0.0-beta")
	if client.CompareSemVer(sv1, sv2) >= 0 || client.CompareSemVer(sv1, sv11) >= 0 || client.CompareSemVer(sv1, sv101) >= 0 ||
		client.CompareSemVer(sv1, sv1) != 0 || client.CompareSemVer(sv1, svPreA) <= 0 || client.CompareSemVer(svPreA, svPreB) >= 0 {
		t.Fatal("SemVer comparison failed")
	}

	// 3. Bundle tar negative cases: symlink, duplicate manifest, duplicate wasm, unexpected entry, missing wasm
	makeTarGz := func(entries []struct {
		hdr  tar.Header
		body []byte
	}) []byte {
		var b bytes.Buffer
		gz := gzip.NewWriter(&b)
		tw := tar.NewWriter(gz)
		for _, e := range entries {
			h := e.hdr
			if h.Typeflag == tar.TypeReg {
				h.Size = int64(len(e.body))
			}
			_ = tw.WriteHeader(&h)
			if len(e.body) > 0 {
				_, _ = tw.Write(e.body)
			}
		}
		_ = tw.Close()
		_ = gz.Close()
		return b.Bytes()
	}
	badBundles := [][]byte{
		makeTarGz([]struct {
			hdr  tar.Header
			body []byte
		}{{hdr: tar.Header{Name: "manifest.json", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}}}),
		makeTarGz([]struct {
			hdr  tar.Header
			body []byte
		}{
			{hdr: tar.Header{Name: "manifest.json", Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte("{}")},
			{hdr: tar.Header{Name: "manifest.json", Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte("{}")},
		}),
		makeTarGz([]struct {
			hdr  tar.Header
			body []byte
		}{
			{hdr: tar.Header{Name: "skill.wasm", Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte{1}},
			{hdr: tar.Header{Name: "skill.wasm", Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte{1}},
		}),
		makeTarGz([]struct {
			hdr  tar.Header
			body []byte
		}{{hdr: tar.Header{Name: "extra.txt", Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte("x")}}),
		makeTarGz([]struct {
			hdr  tar.Header
			body []byte
		}{{hdr: tar.Header{Name: "manifest.json", Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte("{}")}}),
	}
	for i, bb := range badBundles {
		if _, _, _, err := client.ReadBundleBytes(bb); !errors.Is(err, client.ErrBundleInvalid) {
			t.Errorf("badBundles[%d] expected ErrBundleInvalid, got %v", i, err)
		}
	}

	// 4. Transport & config negative cases: HTTP 404, HTTP byte cap, file:// remote host, file:// byte cap, InstallAtomic empty
	notFoundSrv := httptest.NewTLSServer(http.NotFoundHandler())
	defer notFoundSrv.Close()
	cli404, _ := client.New(client.Config{
		RegistryURL: notFoundSrv.URL, PinnedHubKeys: []ed25519.PublicKey{hubPub},
		TLSConfig: notFoundSrv.Client().Transport.(*http.Transport).TLSClientConfig,
	})
	if _, err := cli404.FetchIndex(ctx); err == nil {
		t.Fatal("expected HTTP 404 error")
	}
	cliTinyFile, _ := client.New(client.Config{
		RegistryURL: fileURL(regDir), PinnedHubKeys: []ed25519.PublicKey{hubPub}, MaxIndexBytes: 8,
	})
	if _, err := cliTinyFile.FetchIndex(ctx); !errors.Is(err, client.ErrTransportPolicy) {
		t.Fatalf("expected ErrTransportPolicy on tiny MaxIndexBytes, got %v", err)
	}
	if _, err := client.New(client.Config{RegistryURL: "file://remote.host/dir", PinnedHubKeys: []ed25519.PublicKey{hubPub}}); !errors.Is(err, client.ErrTransportPolicy) {
		t.Fatalf("remote file:// host must fail, got %v", err)
	}
	if _, err := client.New(client.Config{RegistryURL: "https://", PinnedHubKeys: []ed25519.PublicKey{hubPub}}); !errors.Is(err, client.ErrInvalidConfig) {
		t.Fatalf("empty https host must fail")
	}
	if _, err := client.New(client.Config{RegistryURL: "https://ok.local", PinnedHubKeys: []ed25519.PublicKey{{1, 2}}}); !errors.Is(err, client.ErrInvalidConfig) {
		t.Fatalf("short PinnedHubKey must fail")
	}
	if _, err := client.InstallAtomic(client.VerifiedBundle{Manifest: client.SkillManifest{Name: "ok"}}, t.TempDir()); !errors.Is(err, client.ErrBundleInvalid) {
		t.Fatalf("InstallAtomic empty payload must fail")
	}
	if _, err := client.InstallAtomic(client.VerifiedBundle{Manifest: client.SkillManifest{Name: "ok"}, RawManifest: []byte("{}"), WasmBytes: []byte{1}}, ""); !errors.Is(err, client.ErrInvalidConfig) {
		t.Fatalf("InstallAtomic empty dir must fail")
	}
	if _, err := client.InstallAtomic(client.VerifiedBundle{Manifest: client.SkillManifest{Name: "bad name!"}, RawManifest: []byte("{}"), WasmBytes: []byte{1}}, t.TempDir()); !errors.Is(err, client.ErrUnsafeURI) {
		t.Fatalf("InstallAtomic bad char must fail")
	}

	// 5. VerifyManifestSignature tampered wasm & CheckAntiDowngrade bad versions & LoadPublicKey errors
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub := priv.Public().(ed25519.PublicKey)
	bBytes, m := buildSignedTestBundle(t, priv, "x", "1.0.0", client.TrustTierCorporate)
	_, _, wBytes, err := client.ReadBundleBytes(bBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.VerifyManifestSignature(pub, m, append(wBytes, 0x99)); !errors.Is(err, client.ErrHashMismatch) {
		t.Fatalf("tampered internal wasm expected ErrHashMismatch, got %v", err)
	}
	if err := client.VerifyManifestSignature(hubPub, m, wBytes); !errors.Is(err, client.ErrSignatureInvalid) {
		t.Fatalf("wrong author key expected ErrSignatureInvalid, got %v", err)
	}
	if err := client.CheckAntiDowngrade("bad", "1.0.0"); !errors.Is(err, client.ErrInvalidConfig) {
		t.Fatalf("bad installed version expected ErrInvalidConfig")
	}
	if err := client.CheckAntiDowngrade("1.0.0", "bad"); !errors.Is(err, client.ErrInvalidIndex) {
		t.Fatalf("bad target version expected ErrInvalidIndex")
	}
	if _, err := client.LoadPublicKey(""); !errors.Is(err, client.ErrInvalidConfig) {
		t.Fatalf("empty pubkey spec expected ErrInvalidConfig")
	}
	if _, err := client.DecodeSignature([]byte("short")); !errors.Is(err, client.ErrSignatureInvalid) {
		t.Fatalf("short signature expected ErrSignatureInvalid")
	}
}

func TestClientManifestAndHTTPCapCoverage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	regDir, hubPub, authorPub, _ := buildTestRegistryDir(t, 1)

	// HTTPS MaxIndexBytes cap exceeded
	srv := httptest.NewTLSServer(http.FileServer(http.Dir(regDir)))
	t.Cleanup(srv.Close)
	cliCap, _ := client.New(client.Config{
		RegistryURL: srv.URL, PinnedHubKeys: []ed25519.PublicKey{hubPub}, MaxIndexBytes: 8,
		TLSConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig,
	})
	if _, err := cliCap.FetchIndex(ctx); !errors.Is(err, client.ErrTransportPolicy) {
		t.Fatalf("expected ErrTransportPolicy on HTTP byte cap, got %v", err)
	}

	// VerifyBundleIntegrity: same length but 1-bit flipped -> ErrHashMismatch; metadata mismatch -> ErrBundleInvalid
	idxBytes, _ := os.ReadFile(filepath.Join(regDir, "index.json"))
	sigBytes, _ := os.ReadFile(filepath.Join(regDir, "index.json.sig"))
	idx, _ := client.VerifyIndexSignature(idxBytes, sigBytes, []ed25519.PublicKey{hubPub})
	ent := idx.Skills[0]
	rawBundle, _ := os.ReadFile(filepath.Join(regDir, filepath.FromSlash(ent.URI)))
	flipped := bytes.Clone(rawBundle)
	flipped[len(flipped)-1] ^= 0xff
	if _, err := client.VerifyBundleIntegrity(ent, flipped, nil); !errors.Is(err, client.ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch on 1-bit flip, got %v", err)
	}
	wrongMeta := ent
	wrongMeta.Name = "different-name"
	if _, err := client.VerifyBundleIntegrity(wrongMeta, rawBundle, nil); !errors.Is(err, client.ErrBundleInvalid) {
		t.Fatalf("expected ErrBundleInvalid on manifest/index name mismatch, got %v", err)
	}

	// ValidateManifestBasic negative branches
	validM := client.SkillManifest{
		Name: "s", Version: "1.0.0", TrustTier: client.TrustTierCorporate,
		WasmSHA256: strings.Repeat("a", 64), Signature: "aa",
		InputSchema: json.RawMessage(`{}`), OutputSchema: json.RawMessage(`{}`),
		Limits: client.ResourceLimits{MaxFuel: 1, MaxMemoryPages: 1, Timeout: 1, MaxDiskBytes: 2, MaxFiles: 1, MaxFileBytes: 1, MaxStdoutBytes: 1, MaxStderrBytes: 1},
	}
	mCases := []func(m *client.SkillManifest){
		func(m *client.SkillManifest) { m.Name = "" },
		func(m *client.SkillManifest) { m.Version = "bad" },
		func(m *client.SkillManifest) { m.TrustTier = "bad" },
		func(m *client.SkillManifest) { m.Signature = "" },
		func(m *client.SkillManifest) { m.InputSchema = nil },
		func(m *client.SkillManifest) { m.Limits.MaxStdoutBytes = 0 },
		func(m *client.SkillManifest) { m.Limits.MaxMemoryPages = client.MaxWASMMemoryPages + 1 },
		func(m *client.SkillManifest) { m.Limits.MaxFileBytes = 3 },
	}
	for i, mutate := range mCases {
		cp := validM
		mutate(&cp)
		if err := client.ValidateManifestBasic(cp); !errors.Is(err, client.ErrBundleInvalid) {
			t.Errorf("mCases[%d] expected ErrBundleInvalid, got %v", i, err)
		}
	}

	// CanonicalizeJSON trailing & uint64 & bad JSON + ExtractPermissions empty mode
	if _, err := client.CanonicalizeJSON([]byte(`{"u":18446744073709551615}`)); err != nil {
		t.Fatalf("uint64 JCS failed: %v", err)
	}
	if _, err := client.CanonicalizeJSON([]byte(`{}{}`)); err == nil {
		t.Fatal("trailing JSON must fail")
	}
	if _, err := client.CanonicalizeJSON([]byte(`{bad`)); err == nil {
		t.Fatal("invalid JSON must fail")
	}
	if _, err := client.CanonicalMarshal(make(chan int)); err == nil {
		t.Fatal("unmarshalable must fail")
	}
	if _, err := client.VerifyIndexSignature(idxBytes, sigBytes, nil); !errors.Is(err, client.ErrInvalidConfig) {
		t.Fatal("empty PinnedHubKeys must fail")
	}
	if p := client.ExtractPermissions(validM); p.NetworkMode != client.NetworkModeNone {
		t.Fatalf("expected default network_mode=none, got %q", p.NetworkMode)
	}
	_ = authorPub
}

func TestE2EInstallRealPublishedRegistry(t *testing.T) {
	t.Parallel()
	regDir, err := filepath.Abs(filepath.Join("..", "registry"))
	if err != nil {
		t.Fatalf("resolve registry path: %v", err)
	}
	hubPub, err := client.LoadPublicKey(filepath.Join(regDir, "keys", "hub-root.pub"))
	if err != nil {
		t.Fatalf("load real hub-root.pub: %v", err)
	}

	srv := httptest.NewTLSServer(http.FileServer(http.Dir(regDir)))
	t.Cleanup(srv.Close)

	fileURL := "file:///" + strings.TrimPrefix(filepath.ToSlash(regDir), "/")
	modes := []struct {
		name string
		cfg  client.Config
	}{
		{
			name: "https",
			cfg: client.Config{
				RegistryURL:   srv.URL,
				PinnedHubKeys: []ed25519.PublicKey{hubPub},
				TLSConfig:     srv.Client().Transport.(*http.Transport).TLSClientConfig,
			},
		},
		{
			name: "airgap-file",
			cfg: client.Config{
				RegistryURL:   fileURL,
				PinnedHubKeys: []ed25519.PublicKey{hubPub},
			},
		},
	}

	ctx := context.Background()
	for _, tc := range modes {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cli, err := client.New(tc.cfg)
			if err != nil {
				t.Fatalf("client.New: %v", err)
			}
			idx, err := cli.FetchIndex(ctx)
			if err != nil {
				t.Fatalf("FetchIndex: %v", err)
			}
			if idx.Sequence < 1 {
				t.Fatalf("expected sequence >= 1, got %d", idx.Sequence)
			}

			skillsDir := t.TempDir()
			bundle, err := cli.FetchAndVerify(ctx, "tls-cert-audit", "1.0.0", "")
			if err != nil {
				t.Fatalf("FetchAndVerify: %v", err)
			}
			res, err := client.InstallAtomic(bundle, skillsDir)
			if err != nil {
				t.Fatalf("InstallAtomic: %v", err)
			}

			wasmBytes, err := os.ReadFile(res.WasmPath)
			if err != nil {
				t.Fatalf("read installed wasm: %v", err)
			}
			sum := sha256.Sum256(wasmBytes)
			if hex.EncodeToString(sum[:]) != res.WasmSHA256 {
				t.Fatalf("installed wasm sha256 mismatch")
			}

			manifestBytes, err := os.ReadFile(res.ManifestPath)
			if err != nil {
				t.Fatalf("read installed manifest: %v", err)
			}
			var m client.SkillManifest
			if err := json.Unmarshal(manifestBytes, &m); err != nil {
				t.Fatalf("unmarshal installed manifest: %v", err)
			}
			if m.Name != "tls-cert-audit" || m.Version != "1.0.0" {
				t.Fatalf("unexpected manifest identity: %s@%s", m.Name, m.Version)
			}
			entries, err := os.ReadDir(skillsDir)
			if err != nil {
				t.Fatalf("readdir skillsDir: %v", err)
			}
			if len(entries) != 2 {
				t.Fatalf("expected exactly 2 installed files (no temp leftovers), got %d", len(entries))
			}
		})
	}
}
