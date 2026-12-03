package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	vraxter "github.com/vraxter/sdks/go"
	"github.com/vraxter/sdks/go/mock"
)

func TestSecretLeakScannerRedactsAndDetectsRealPatterns(t *testing.T) {
	host := mock.NewHost()
	host.SetClock(time.Date(2026, 12, 3, 1, 0, 0, 0, time.UTC))

	fakeAWS := "AKIA" + "IOSFODNN7EXAMPLE"
	// Use non-placeholder realistic synthetic key
	synthAWS := "AKIA" + "Q7W9Z2M4N8K1P3R5"
	synthDB := "postgres://admin:S3cur3P4ssW0rd99@db.internal:5432/prod"

	in := ScanInput{
		Documents: []DocumentInput{
			{
				Name: ".env.prod",
				Content: "APP_ENV=production\n" +
					"AWS_ACCESS_KEY_ID=" + synthAWS + "\n" +
					"EXAMPLE_KEY=" + fakeAWS + "\n" +
					"DATABASE_URL=" + synthDB + "\n",
			},
		},
		ReportFormat: "both",
	}
	rawIn, _ := json.Marshal(in)
	var stdout, stderr bytes.Buffer
	code := vraxter.Execute(host.Context(), bytes.NewReader(rawIn), &stdout, &stderr, runScan)
	if code != vraxter.ExitCodeOK {
		t.Fatalf("expected ExitCodeOK, got %d (stderr=%s)", code, stderr.String())
	}

	// CRITICAL ZERO-LEAK INVARIANT: raw secrets MUST NEVER appear anywhere in stdout or artifacts!
	if strings.Contains(stdout.String(), synthAWS) || strings.Contains(stdout.String(), "S3cur3P4ssW0rd99") {
		t.Fatalf("CRITICAL: raw secret leaked in skill output!\n%s", stdout.String())
	}

	var out ScanOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if out.OverallSeverity != "FAIL" || out.Summary.HighFindings != 2 {
		t.Fatalf("expected FAIL with 2 high findings (placeholder skipped), got %+v", out.Summary)
	}
	if len(out.Artifacts) != 2 {
		t.Fatalf("expected 2 SHA-256 report artifacts, got %d", len(out.Artifacts))
	}
}

func TestSecretLeakScannerCleanDocumentPasses(t *testing.T) {
	host := mock.NewHost()
	in := ScanInput{
		Documents:    []DocumentInput{{Name: "config.yaml", Content: "tenant: default\nport: 8443\n"}},
		ReportFormat: "json",
	}
	rawIn, _ := json.Marshal(in)
	var stdout, stderr bytes.Buffer
	if code := vraxter.Execute(host.Context(), bytes.NewReader(rawIn), &stdout, &stderr, runScan); code != vraxter.ExitCodeOK {
		t.Fatalf("expected ExitCodeOK, got %d", code)
	}
	var out ScanOutput
	_ = json.Unmarshal(stdout.Bytes(), &out)
	if out.OverallSeverity != "PASS" || out.Summary.TotalFindings != 0 {
		t.Fatalf("expected PASS with 0 findings, got %+v", out)
	}
}
