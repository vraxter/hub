package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServeMirrorTLSFlagsAndLifecycle(t *testing.T) {
	regDir := t.TempDir()
	var stdout, stderr bytes.Buffer

	// Mismatched --tls-cert without --tls-key must fail closed immediately.
	err := run(context.Background(), []string{
		"serve", "--registry", regDir, "--addr", "127.0.0.1:0", "--tls-cert", "only-cert.pem",
	}, &stdout, &stderr)
	if err == nil {
		t.Fatal("expected error when --tls-cert is provided without --tls-key")
	}

	// Generate self-signed cert/key pair and start ServeMirrorTLS cleanly.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(regDir, "hub.crt")
	keyPath := filepath.Join(regDir, "hub.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := run(ctx, []string{
		"serve", "--registry", regDir, "--addr", "127.0.0.1:0",
		"--tls-cert", certPath, "--tls-key", keyPath,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("ServeMirrorTLS failed: %v", err)
	}
}
