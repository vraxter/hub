package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// NewMirrorHandler builds a hardened, read-only HTTP handler serving registry
// files (/index.json, /index.json.sig, /keys/*, /packages/*, /registry/*) and
// optionally a pre-built static web UI directory (webDistDir).
func NewMirrorHandler(registryDir, webDistDir string) (http.Handler, error) {
	if strings.TrimSpace(registryDir) == "" {
		return nil, errors.New("--registry directory is required")
	}
	absReg, err := filepath.Abs(registryDir)
	if err != nil {
		return nil, fmt.Errorf("resolve registry dir: %w", err)
	}
	realReg, err := filepath.EvalSymlinks(absReg)
	if err != nil {
		return nil, fmt.Errorf("registry dir unavailable: %w", err)
	}

	var realWeb string
	if strings.TrimSpace(webDistDir) != "" {
		absWeb, err := filepath.Abs(webDistDir)
		if err != nil {
			return nil, fmt.Errorf("resolve web-dist dir: %w", err)
		}
		realWeb, err = filepath.EvalSymlinks(absWeb)
		if err != nil {
			return nil, fmt.Errorf("web-dist dir unavailable: %w", err)
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rawPath := r.URL.Path
		if strings.ContainsAny(rawPath, "\\\x00") || strings.Contains(rawPath, "..") {
			http.Error(w, "forbidden path", http.StatusBadRequest)
			return
		}
		cleaned := path.Clean("/" + rawPath)
		if hasHiddenOrKeySegment(cleaned) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		// Route registry endpoints cleanly under both /registry/* and root paths.
		if rest, ok := strings.CutPrefix(cleaned, "/registry/"); ok {
			serveConfinedFile(w, r, realReg, rest)
			return
		}
		if cleaned == "/index.json" || cleaned == "/index.json.sig" ||
			strings.HasPrefix(cleaned, "/keys/") || strings.HasPrefix(cleaned, "/packages/") {
			serveConfinedFile(w, r, realReg, strings.TrimPrefix(cleaned, "/"))
			return
		}
		if realWeb != "" {
			rel := strings.TrimPrefix(cleaned, "/")
			if rel == "" {
				rel = "index.html"
			}
			serveConfinedWeb(w, r, realWeb, rel)
			return
		}
		http.NotFound(w, r)
	}), nil
}

// ServeMirror runs the read-only mirror HTTP server until ctx is canceled.
func ServeMirror(ctx context.Context, addr, registryDir, webDistDir string) error {
	return ServeMirrorTLS(ctx, addr, registryDir, webDistDir, "", "")
}

// ServeMirrorTLS runs the read-only mirror HTTP or HTTPS (TLS >= 1.2) server
// until ctx is canceled. When tlsCert and tlsKey are non-empty, TLS is enforced.
func ServeMirrorTLS(ctx context.Context, addr, registryDir, webDistDir, tlsCert, tlsKey string) error {
	certPath := strings.TrimSpace(tlsCert)
	keyPath := strings.TrimSpace(tlsKey)
	if (certPath == "") != (keyPath == "") {
		return errors.New("both tlsCert and tlsKey must be specified together")
	}
	handler, err := NewMirrorHandler(registryDir, webDistDir)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if certPath != "" {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	errCh := make(chan error, 1)
	go func() {
		var serveErr error
		if certPath != "" {
			serveErr = srv.ListenAndServeTLS(certPath, keyPath)
		} else {
			serveErr = srv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func serveConfinedWeb(w http.ResponseWriter, r *http.Request, root, rel string) {
	full := filepath.Join(root, filepath.FromSlash(rel))
	if info, err := os.Stat(full); err == nil && info.IsDir() {
		rel = path.Join(rel, "index.html")
	}
	serveConfinedFile(w, r, root, rel)
}

func serveConfinedFile(w http.ResponseWriter, r *http.Request, root, rel string) {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	relCheck, err := filepath.Rel(root, resolved)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	if ct := mimeForExt(strings.ToLower(filepath.Ext(resolved))); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	http.ServeFile(w, r, resolved)
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:")
	w.Header().Set("Cache-Control", "no-cache")
}

func hasHiddenOrKeySegment(cleaned string) bool {
	for _, seg := range strings.Split(strings.TrimPrefix(cleaned, "/"), "/") {
		if seg == "" {
			continue
		}
		if strings.HasPrefix(seg, ".") || strings.HasSuffix(strings.ToLower(seg), ".key") || strings.HasSuffix(strings.ToLower(seg), ".pem") {
			return true
		}
	}
	return false
}

func mimeForExt(ext string) string {
	switch ext {
	case ".json":
		return "application/json; charset=utf-8"
	case ".sig", ".pub":
		return "text/plain; charset=utf-8"
	case ".vxpkg":
		return "application/vnd.vraxter.vxpkg+gzip"
	case ".html":
		return "text/html; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".js":
		return "application/javascript; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	default:
		return ""
	}
}
