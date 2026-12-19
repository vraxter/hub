package client_test

import (
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/vraxter/hub/client"
)

func TestClientLoopbackHTTPAndCustomRootCA(t *testing.T) {
	ctx := context.Background()
	regDir, hubPub, authorPub, _ := buildTestRegistryDir(t, 5)

	// 1. Loopback http:// (local Air-Gap `vxhub serve`) must succeed with full Ed25519 verification.
	httpSrv := httptest.NewServer(http.FileServer(http.Dir(regDir)))
	defer httpSrv.Close()

	cliLoop, err := client.New(client.Config{
		RegistryURL:      httpSrv.URL,
		PinnedHubKeys:    []ed25519.PublicKey{hubPub},
		PinnedAuthorKeys: []ed25519.PublicKey{authorPub},
	})
	if err != nil {
		t.Fatalf("loopback http client.New failed: %v", err)
	}
	idx, err := cliLoop.FetchIndex(ctx)
	if err != nil || len(idx.Skills) == 0 {
		t.Fatalf("loopback FetchIndex failed: %v (skills=%d)", err, len(idx.Skills))
	}

	// 2. Non-loopback http:// must still be rejected fail-closed with ErrTransportPolicy.
	for _, bad := range []string{"http://10.0.0.5:8080/registry", "http://hub.internal:8080"} {
		if _, err := client.New(client.Config{
			RegistryURL:   bad,
			PinnedHubKeys: []ed25519.PublicKey{hubPub},
		}); !errors.Is(err, client.ErrTransportPolicy) {
			t.Fatalf("expected ErrTransportPolicy for %q, got %v", bad, err)
		}
	}

	// 3. HTTPS with corporate/self-signed RootCAFile must succeed without insecure skips.
	tlsSrv := httptest.NewTLSServer(http.FileServer(http.Dir(regDir)))
	defer tlsSrv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	caFile := filepath.Join(t.TempDir(), "corp-hub-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	cliCA, err := client.New(client.Config{
		RegistryURL:      tlsSrv.URL,
		PinnedHubKeys:    []ed25519.PublicKey{hubPub},
		PinnedAuthorKeys: []ed25519.PublicKey{authorPub},
		RootCAFile:       caFile,
	})
	if err != nil {
		t.Fatalf("RootCAFile client.New failed: %v", err)
	}
	if _, err := cliCA.FetchIndex(ctx); err != nil {
		t.Fatalf("HTTPS FetchIndex with RootCAFile failed: %v", err)
	}

	// 4. Invalid/missing RootCAFile fails closed with ErrInvalidConfig.
	if _, err := client.New(client.Config{
		RegistryURL:   tlsSrv.URL,
		PinnedHubKeys: []ed25519.PublicKey{hubPub},
		RootCAFile:    filepath.Join(t.TempDir(), "missing.pem"),
	}); !errors.Is(err, client.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for missing RootCAFile, got %v", err)
	}
}
