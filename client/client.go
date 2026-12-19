package client

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultTimeout        = 15 * time.Second
	defaultMaxIndexBytes  = 4 << 20  // 4 MiB
	defaultMaxBundleBytes = 64 << 20 // 64 MiB
	maxSigBytes           = 1024
)

// Config configures a hardened Vraxter Hub Client for online HTTPS, local
// loopback Air-Gap Hub HTTP mirrors, or confined file:// mirrors.
type Config struct {
	RegistryURL      string
	PinnedHubKeys    []ed25519.PublicKey
	PinnedAuthorKeys []ed25519.PublicKey
	LastSeenSequence uint64
	Timeout          time.Duration
	MaxIndexBytes    int64
	MaxBundleBytes   int64
	TLSConfig        *tls.Config
	RootCAFile       string
	RootCAPEM        []byte
}

// Client fetches, cryptographically verifies, searches, and installs skills from Vraxter Hub.
type Client struct {
	isFile         bool
	fileRoot       string
	baseURL        *url.URL
	httpClient     *http.Client
	pinnedHubKeys  []ed25519.PublicKey
	pinnedAuthors  []ed25519.PublicKey
	maxIndexBytes  int64
	maxBundleBytes int64

	mu               sync.Mutex
	lastSeenSequence uint64
}

// New validates Config fail-closed and builds a Client enforcing TLS >= 1.2
// (https://) or confined filesystem roots (file://).
func New(cfg Config) (*Client, error) {
	rawURL := strings.TrimSpace(cfg.RegistryURL)
	if rawURL == "" {
		return nil, fmt.Errorf("%w: RegistryURL is required", ErrInvalidConfig)
	}
	if len(cfg.PinnedHubKeys) == 0 {
		return nil, fmt.Errorf("%w: at least one PinnedHubKey is required", ErrInvalidConfig)
	}
	for _, k := range cfg.PinnedHubKeys {
		if len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: invalid PinnedHubKey length", ErrInvalidConfig)
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid RegistryURL: %v", ErrInvalidConfig, err)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	maxIdx := cfg.MaxIndexBytes
	if maxIdx <= 0 {
		maxIdx = defaultMaxIndexBytes
	}
	maxBnd := cfg.MaxBundleBytes
	if maxBnd <= 0 {
		maxBnd = defaultMaxBundleBytes
	}

	c := &Client{
		pinnedHubKeys:    slices.Clone(cfg.PinnedHubKeys),
		pinnedAuthors:    slices.Clone(cfg.PinnedAuthorKeys),
		maxIndexBytes:    maxIdx,
		maxBundleBytes:   maxBnd,
		lastSeenSequence: cfg.LastSeenSequence,
	}

	switch strings.ToLower(u.Scheme) {
	case "file":
		root, err := parseFileRoot(u)
		if err != nil {
			return nil, err
		}
		c.isFile = true
		c.fileRoot = root
	case "https":
		if u.Host == "" {
			return nil, fmt.Errorf("%w: https RegistryURL requires host", ErrInvalidConfig)
		}
		if !strings.HasSuffix(u.Path, "/") {
			u.Path += "/"
		}
		tlsCfg, err := mergeTLSConfig(cfg.TLSConfig, cfg.RootCAFile, cfg.RootCAPEM)
		if err != nil {
			return nil, err
		}
		c.baseURL = u
		c.httpClient = buildHardenedHTTPClient("https", u.Host, timeout, tlsCfg)
	case "http":
		if u.Host == "" {
			return nil, fmt.Errorf("%w: http RegistryURL requires host", ErrInvalidConfig)
		}
		if !isLoopbackHost(u.Hostname()) {
			return nil, fmt.Errorf("%w: unsupported scheme %q for non-loopback host %q (only https://, file://, or loopback http:// allowed)", ErrTransportPolicy, u.Scheme, u.Hostname())
		}
		if !strings.HasSuffix(u.Path, "/") {
			u.Path += "/"
		}
		c.baseURL = u
		c.httpClient = buildHardenedHTTPClient("http", u.Host, timeout, nil)
	default:
		return nil, fmt.Errorf("%w: unsupported scheme %q (only https://, file://, or loopback http:// allowed)", ErrTransportPolicy, u.Scheme)
	}
	return c, nil
}

// LastSeenSequence returns the highest verified catalog sequence observed by this client.
func (c *Client) LastSeenSequence() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastSeenSequence
}

// FetchIndex downloads index.json and index.json.sig, verifies the Hub Ed25519
// signature and RFC 8785 canonical form, and enforces monotonic anti-rollback.
func (c *Client) FetchIndex(ctx context.Context) (Index, error) {
	indexBytes, err := c.fetchResource(ctx, "index.json", c.maxIndexBytes)
	if err != nil {
		return Index{}, err
	}
	sigBytes, err := c.fetchResource(ctx, "index.json.sig", maxSigBytes)
	if err != nil {
		return Index{}, err
	}
	idx, err := VerifyIndexSignature(indexBytes, sigBytes, c.pinnedHubKeys)
	if err != nil {
		return Index{}, err
	}
	c.mu.Lock()
	if err := CheckAntiRollback(idx, c.lastSeenSequence); err != nil {
		c.mu.Unlock()
		return Index{}, err
	}
	c.lastSeenSequence = idx.Sequence
	c.mu.Unlock()
	return idx, nil
}

// Search fetches the verified index and filters matching skill entries.
func (c *Client) Search(ctx context.Context, f SearchFilter) ([]SkillEntry, error) {
	idx, err := c.FetchIndex(ctx)
	if err != nil {
		return nil, err
	}
	q := strings.ToLower(strings.TrimSpace(f.Query))
	cat := strings.ToLower(strings.TrimSpace(f.Category))
	tier := strings.ToLower(strings.TrimSpace(f.TrustTier))
	mode := strings.ToLower(strings.TrimSpace(f.Mode))
	tag := strings.ToLower(strings.TrimSpace(f.Tag))

	var out []SkillEntry
	for _, sk := range idx.Skills {
		if cat != "" && strings.ToLower(sk.Category) != cat {
			continue
		}
		if tier != "" && strings.ToLower(sk.TrustTier) != tier {
			continue
		}
		if mode != "" && strings.ToLower(sk.Mode) != mode {
			continue
		}
		if tag != "" && !hasTag(sk.Tags, tag) {
			continue
		}
		if q != "" && !matchesQuery(sk, q) {
			continue
		}
		out = append(out, sk)
	}
	return out, nil
}

// Resolve locates an exact skill version or the highest SemVer when version is "" or "latest".
func (c *Client) Resolve(ctx context.Context, name, version string) (SkillEntry, error) {
	idx, err := c.FetchIndex(ctx)
	if err != nil {
		return SkillEntry{}, err
	}
	return ResolveInIndex(idx, name, version)
}

// ResolveInIndex selects the exact or highest SemVer entry for name inside idx.
func ResolveInIndex(idx Index, name, version string) (SkillEntry, error) {
	targetName := strings.TrimSpace(name)
	targetVer := strings.TrimSpace(version)
	wantLatest := targetVer == "" || strings.EqualFold(targetVer, "latest")

	var best *SkillEntry
	var bestSV SemVer
	for i := range idx.Skills {
		sk := &idx.Skills[i]
		if sk.Name != targetName {
			continue
		}
		if !wantLatest {
			if sk.Version == targetVer {
				return *sk, nil
			}
			continue
		}
		sv, err := ParseSemVer(sk.Version)
		if err != nil {
			continue
		}
		if best == nil || CompareSemVer(sv, bestSV) > 0 {
			best = sk
			bestSV = sv
		}
	}
	if best == nil {
		return SkillEntry{}, fmt.Errorf("%w: %s@%s", ErrSkillNotFound, targetName, targetVer)
	}
	return *best, nil
}

// FetchAndVerify resolves a skill, enforces anti-downgrade against installedVersion,
// downloads its .vxpkg safely, and verifies bundle SHA-256 + internal author Ed25519.
func (c *Client) FetchAndVerify(ctx context.Context, name, version, installedVersion string) (VerifiedBundle, error) {
	entry, err := c.Resolve(ctx, name, version)
	if err != nil {
		return VerifiedBundle{}, err
	}
	if err := CheckAntiDowngrade(installedVersion, entry.Version); err != nil {
		return VerifiedBundle{}, err
	}
	relURI, err := ValidateRelativeURI(entry.URI)
	if err != nil {
		return VerifiedBundle{}, err
	}
	bundleBytes, err := c.fetchResource(ctx, relURI, c.maxBundleBytes)
	if err != nil {
		return VerifiedBundle{}, err
	}
	return VerifyBundleIntegrity(entry, bundleBytes, c.pinnedAuthors)
}

// InstallFromHub combines FetchAndVerify with InstallAtomic into vraxterd's skillsDir.
func (c *Client) InstallFromHub(ctx context.Context, name, version, installedVersion, skillsDir string) (InstallResult, error) {
	bundle, err := c.FetchAndVerify(ctx, name, version, installedVersion)
	if err != nil {
		return InstallResult{}, err
	}
	return InstallAtomic(bundle, skillsDir)
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if strings.ToLower(strings.TrimSpace(t)) == want {
			return true
		}
	}
	return false
}

func matchesQuery(sk SkillEntry, q string) bool {
	if strings.Contains(strings.ToLower(sk.Name), q) ||
		strings.Contains(strings.ToLower(sk.Description), q) ||
		strings.Contains(strings.ToLower(sk.Category), q) {
		return true
	}
	for _, t := range sk.Tags {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	return false
}
