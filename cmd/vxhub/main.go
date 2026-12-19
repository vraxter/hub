// Command vxhub is the pure-Go (CGO_ENABLED=0) CLI for managing Vraxter Hub:
// Ed25519 root keygen, RFC 8785 (JCS) signed catalog generation, offline
// registry verification, and read-only air-gapped HTTP mirror serving.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "vxhub error: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: vxhub <keygen | build | verify | serve> [flags]")
	}
	switch args[0] {
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "build":
		return runBuild(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "serve":
		return runServe(ctx, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown subcommand %q (expected: keygen, build, verify, serve)", args[0])
	}
}

func runKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vxhub keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPriv := fs.String("out-priv", "hub.key", "output path for Ed25519 private key (0600)")
	outPub := fs.String("out-pub", "hub.pub", "output path for Ed25519 public key (64-char hex)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pubHex, fp, err := GenerateKeyPair(*outPriv, *outPub)
	if err != nil {
		return err
	}
	return writeJSON(stdout, map[string]any{
		"private_key_path": *outPriv,
		"public_key_path":  *outPub,
		"public_key_hex":   pubHex,
		"fingerprint":      fp,
	})
}

func runBuild(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vxhub build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pkgsDir := fs.String("packages-dir", "./registry/packages", "directory containing signed .vxpkg packages")
	authorKeysDir := fs.String("author-keys-dir", "", "optional directory of trusted author *.pub keys (defaults to <out-dir>/keys/authors)")
	keyPath := fs.String("key", "", "path to Hub root Ed25519 private key")
	sequence := fs.Uint64("sequence", 1, "monotonically increasing anti-rollback sequence number")
	outDir := fs.String("out-dir", "./registry", "target directory for index.json and index.json.sig")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := BuildRegistry(BuildConfig{
		PackagesDir:   *pkgsDir,
		AuthorKeysDir: *authorKeysDir,
		PrivKeyPath:   *keyPath,
		Sequence:      *sequence,
		OutDir:        *outDir,
	})
	if err != nil {
		return err
	}
	return writeJSON(stdout, res)
}

func runVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vxhub verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	regDir := fs.String("registry", "./registry", "path to registry directory containing index.json")
	pubSpec := fs.String("pubkey", "", "Hub root Ed25519 public key (file path or 64-char hex)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*pubSpec) == "" {
		return errors.New("usage: vxhub verify --registry DIR --pubkey FILE|HEX")
	}
	res, err := VerifyRegistry(*regDir, *pubSpec)
	if err != nil {
		return err
	}
	return writeJSON(stdout, res)
}

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vxhub serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	regDir := fs.String("registry", "./registry", "path to signed registry directory")
	webDist := fs.String("web-dist", "", "optional path to built static web directory")
	addr := fs.String("addr", "127.0.0.1:8080", "listen address for read-only mirror HTTP/HTTPS server")
	tlsCert := fs.String("tls-cert", "", "optional PEM certificate file to enable HTTPS (TLS >= 1.2)")
	tlsKey := fs.String("tls-key", "", "optional PEM private key file to enable HTTPS (requires --tls-cert)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (strings.TrimSpace(*tlsCert) == "") != (strings.TrimSpace(*tlsKey) == "") {
		return errors.New("--tls-cert and --tls-key must be provided together")
	}
	_ = writeJSON(stdout, map[string]any{
		"status":   "serving",
		"addr":     *addr,
		"tls":      strings.TrimSpace(*tlsCert) != "",
		"registry": *regDir,
		"web_dist": *webDist,
	})
	return ServeMirrorTLS(ctx, *addr, *regDir, *webDist, *tlsCert, *tlsKey)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
