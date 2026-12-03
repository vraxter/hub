package main

import (
	"bytes"
	"encoding/json"
	"testing"

	vraxter "github.com/vraxter/sdks/go"
	"github.com/vraxter/sdks/go/mock"
)

func TestWebhookDispatchInjectsSecretHeaderAndEmitsReceipt(t *testing.T) {
	host := mock.NewHost()
	var captured vraxter.HTTPRequest
	host.OnHTTPFunc("POST", "https://siem.corp.internal/hooks/vraxter", func(req vraxter.HTTPRequest) (vraxter.HTTPResponse, error) {
		captured = req
		return vraxter.HTTPResponse{StatusCode: 202, Body: `{"accepted":true}`}, nil
	})

	in := DispatchInput{
		WebhookURL:     "https://siem.corp.internal/hooks/vraxter",
		Severity:       "CRITICAL",
		Title:          "TLS Leaf Expiry < 7 Days",
		Summary:        "edge-gw-01 certificate expires in 3 days",
		ControlIDs:     []string{"TLS-001", "DORA-ART17"},
		ArtifactSHA256: "abcdef0123456789",
		UseAuthSecret:  true,
	}
	rawIn, _ := json.Marshal(in)
	var stdout, stderr bytes.Buffer
	if code := vraxter.Execute(host.Context(), bytes.NewReader(rawIn), &stdout, &stderr, runDispatch); code != vraxter.ExitCodeOK {
		t.Fatalf("expected ExitCodeOK, got %d (stderr=%s)", code, stderr.String())
	}

	inj, ok := captured.SecretHeaders["authorization"]
	if !ok || inj.Ref != "WEBHOOK_AUTH_TOKEN" || inj.Prefix != "Bearer " {
		t.Fatalf("expected SecretBroker wire injection header, got %+v", captured.SecretHeaders)
	}

	var out DispatchOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Dispatched || out.StatusCode != 202 || !out.AuthSecretInjected || len(out.Artifacts) != 1 {
		t.Fatalf("unexpected dispatch output: %+v", out)
	}
}

func TestWebhookDispatchRejectsPlaintextHTTP(t *testing.T) {
	host := mock.NewHost()
	in := DispatchInput{
		WebhookURL: "http://insecure.corp.internal/hook",
		Severity:   "HIGH",
		Title:      "Test",
		Summary:    "Must reject plaintext http",
	}
	rawIn, _ := json.Marshal(in)
	var stdout, stderr bytes.Buffer
	if code := vraxter.Execute(host.Context(), bytes.NewReader(rawIn), &stdout, &stderr, runDispatch); code != vraxter.ExitCodeInvalidInput {
		t.Fatalf("expected ExitCodeInvalidInput for http:// webhook, got %d", code)
	}
}
