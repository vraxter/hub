package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"

	vraxter "github.com/vraxter/sdks/go"
	"github.com/vraxter/sdks/go/mock"
)

func TestOIDCJWKSAuditDetectsPrivateLeakWeakRSAAndMissingPKCE(t *testing.T) {
	host := mock.NewHost()
	host.OnHTTP("GET", "https://idp.corp.internal/.well-known/openid-configuration", vraxter.HTTPResponse{
		StatusCode: 200,
		Body: `{
		  "issuer": "https://idp.corp.internal",
		  "authorization_endpoint": "https://idp.corp.internal/auth",
		  "token_endpoint": "http://idp.corp.internal/token",
		  "jwks_uri": "https://idp.corp.internal/jwks.json",
		  "response_types_supported": ["code", "id_token token"],
		  "id_token_signing_alg_values_supported": ["RS256", "none"],
		  "code_challenge_methods_supported": ["plain"]
		}`,
	}, nil)
	weakMod := base64.RawURLEncoding.EncodeToString(make([]byte, 128)) // 1024-bit RSA
	host.OnHTTP("GET", "https://idp.corp.internal/jwks.json", vraxter.HTTPResponse{
		StatusCode: 200,
		Body:       `{"keys":[{"kty":"RSA","kid":"k1","alg":"RS256","n":"` + weakMod + `","d":"LEAKED_PRIV"}]}`,
	}, nil)

	in := AuditInput{IssuerURL: "https://idp.corp.internal", ReportFormat: "both"}
	rawIn, _ := json.Marshal(in)
	var stdout, stderr bytes.Buffer
	if code := vraxter.Execute(host.Context(), bytes.NewReader(rawIn), &stdout, &stderr, runAudit); code != vraxter.ExitCodeOK {
		t.Fatalf("expected ExitCodeOK, got %d (stderr=%s)", code, stderr.String())
	}
	var out AuditOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.OverallSeverity != "FAIL" || len(out.Findings) < 5 {
		t.Fatalf("expected FAIL with >=5 findings, got %+v", out)
	}
	if len(out.Artifacts) != 2 {
		t.Fatalf("expected 2 artifacts, got %d", len(out.Artifacts))
	}
}

func TestOIDCJWKSAuditHardenedProviderPasses(t *testing.T) {
	host := mock.NewHost()
	host.OnHTTP("GET", "https://auth.corp.internal/.well-known/openid-configuration", vraxter.HTTPResponse{
		StatusCode: 200,
		Body: `{
		  "issuer": "https://auth.corp.internal",
		  "authorization_endpoint": "https://auth.corp.internal/authorize",
		  "token_endpoint": "https://auth.corp.internal/token",
		  "jwks_uri": "https://auth.corp.internal/jwks.json",
		  "response_types_supported": ["code"],
		  "id_token_signing_alg_values_supported": ["RS256", "ES256"],
		  "code_challenge_methods_supported": ["S256"]
		}`,
	}, nil)
	strongMod := base64.RawURLEncoding.EncodeToString(make([]byte, 256)) // 2048-bit RSA
	host.OnHTTP("GET", "https://auth.corp.internal/jwks.json", vraxter.HTTPResponse{
		StatusCode: 200,
		Body:       `{"keys":[{"kty":"RSA","kid":"prod-2026-01","alg":"RS256","n":"` + strongMod + `"}]}`,
	}, nil)

	in := AuditInput{IssuerURL: "https://auth.corp.internal", ReportFormat: "json"}
	rawIn, _ := json.Marshal(in)
	var stdout, stderr bytes.Buffer
	if code := vraxter.Execute(host.Context(), bytes.NewReader(rawIn), &stdout, &stderr, runAudit); code != vraxter.ExitCodeOK {
		t.Fatalf("expected ExitCodeOK, got %d", code)
	}
	var out AuditOutput
	_ = json.Unmarshal(stdout.Bytes(), &out)
	if out.OverallSeverity != "PASS" || len(out.Findings) != 0 {
		t.Fatalf("expected PASS with 0 findings, got %+v", out)
	}
}
