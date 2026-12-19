package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func mergeTLSConfig(customTLS *tls.Config, rootCAFile string, rootCAPEM []byte) (*tls.Config, error) {
	var pemBytes []byte
	if path := strings.TrimSpace(rootCAFile); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("%w: read RootCAFile: %v", ErrInvalidConfig, err)
		}
		pemBytes = append(pemBytes, raw...)
	}
	if len(rootCAPEM) > 0 {
		if len(pemBytes) > 0 {
			pemBytes = append(pemBytes, '\n')
		}
		pemBytes = append(pemBytes, rootCAPEM...)
	}
	if len(pemBytes) == 0 {
		return customTLS, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("%w: RootCA contains no valid PEM certificates", ErrInvalidConfig)
	}
	var out *tls.Config
	if customTLS != nil {
		out = customTLS.Clone()
	} else {
		out = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	out.RootCAs = pool
	return out, nil
}

func buildHardenedHTTPClient(expectedScheme, originHost string, timeout time.Duration, customTLS *tls.Config) *http.Client {
	transport := &http.Transport{}
	if strings.EqualFold(expectedScheme, "https") {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if customTLS != nil {
			tlsCfg = customTLS.Clone()
			if tlsCfg.MinVersion < tls.VersionTLS12 {
				tlsCfg.MinVersion = tls.VersionTLS12
			}
		}
		transport.TLSClientConfig = tlsCfg
		transport.TLSHandshakeTimeout = timeout
	}
	hostLower := strings.ToLower(originHost)
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("%w: too many redirects", ErrTransportPolicy)
			}
			if !strings.EqualFold(req.URL.Scheme, expectedScheme) {
				return fmt.Errorf("%w: redirect scheme change to %s blocked", ErrTransportPolicy, req.URL.Scheme)
			}
			if !strings.EqualFold(req.URL.Host, hostLower) {
				return fmt.Errorf("%w: cross-host redirect to %s blocked", ErrTransportPolicy, req.URL.Host)
			}
			return nil
		},
	}
}

func (c *Client) fetchResource(ctx context.Context, relPath string, maxBytes int64) ([]byte, error) {
	cleanRel, err := ValidateRelativeURI(relPath)
	if err != nil {
		return nil, err
	}
	if c.isFile {
		return c.readFileConfined(cleanRel, maxBytes)
	}
	targetURL := c.baseURL.ResolveReference(&url.URL{Path: cleanRel})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: unexpected HTTP status %d", cleanRel, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d byte cap", ErrTransportPolicy, cleanRel, maxBytes)
	}
	return data, nil
}

func (c *Client) readFileConfined(cleanRel string, maxBytes int64) ([]byte, error) {
	full := filepath.Join(c.fileRoot, filepath.FromSlash(cleanRel))
	rel, err := filepath.Rel(c.fileRoot, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("%w: path escapes file:// root", ErrUnsafeURI)
	}
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		return nil, err
	}
	relResolved, err := filepath.Rel(c.fileRoot, resolved)
	if err != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("%w: symlink escapes file:// root", ErrUnsafeURI)
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d byte cap", ErrTransportPolicy, cleanRel, maxBytes)
	}
	return data, nil
}

func parseFileRoot(u *url.URL) (string, error) {
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return "", fmt.Errorf("%w: remote file:// host %q rejected", ErrTransportPolicy, u.Host)
	}
	p := u.Path
	if runtime.GOOS == "windows" && len(p) >= 3 && p[0] == '/' && p[2] == ':' {
		p = p[1:]
	}
	abs, err := filepath.Abs(filepath.FromSlash(p))
	if err != nil {
		return "", fmt.Errorf("%w: resolve file root: %v", ErrInvalidConfig, err)
	}
	realRoot, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("%w: file root %q unavailable: %v", ErrInvalidConfig, abs, err)
	}
	return realRoot, nil
}
