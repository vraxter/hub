package main

import (
	"bytes"
	"encoding/json"
	"testing"

	vraxter "github.com/vraxter/sdks/go"
	"github.com/vraxter/sdks/go/mock"
)

func TestHTTPSecurityAuditDetectsCORSLeakAndExposedEnv(t *testing.T) {
	host := mock.NewHost()
	host.OnHTTP("GET", "https://api.corp.internal/.env", vraxter.HTTPResponse{
		StatusCode: 200,
		Body:       "DB_PASS=secret",
	}, nil)
	host.OnHTTP("GET", "https://api.corp.internal", vraxter.HTTPResponse{
		StatusCode: 200,
		Headers: map[string]string{
			"access-control-allow-origin":      "*",
			"access-control-allow-credentials": "true",
			"server":                           "nginx/1.24.0",
			"set-cookie":                       "sid=abc123; Path=/",
		},
	}, nil)

	in := AuditInput{
		Targets:      []TargetInput{{URL: "https://api.corp.internal/", CheckSensitivePaths: true}},
		ReportFormat: "both",
	}
	rawIn, _ := json.Marshal(in)
	var stdout, stderr bytes.Buffer
	if code := vraxter.Execute(host.Context(), bytes.NewReader(rawIn), &stdout, &stderr, runAudit); code != vraxter.ExitCodeOK {
		t.Fatalf("expected ExitCodeOK, got %d (stderr=%s)", code, stderr.String())
	}
	var out AuditOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.OverallSeverity != "FAIL" || out.Summary.Failed != 1 || len(out.Results[0].Findings) < 5 {
		t.Fatalf("expected FAIL with >=5 findings, got %+v", out)
	}
	if len(out.Artifacts) != 2 {
		t.Fatalf("expected 2 artifacts, got %d", len(out.Artifacts))
	}
}

func TestHTTPSecurityAuditHardenedEndpointPasses(t *testing.T) {
	host := mock.NewHost()
	host.OnHTTP("GET", "https://secure.corp.internal", vraxter.HTTPResponse{
		StatusCode: 200,
		Headers: map[string]string{
			"strict-transport-security": "max-age=63072000; includeSubDomains; preload",
			"content-security-policy":   "default-src 'self'; frame-ancestors 'none'",
			"x-content-type-options":    "nosniff",
			"set-cookie":                "sid=abc; Secure; HttpOnly; SameSite=Strict",
		},
	}, nil)
	reqCSP := true
	in := AuditInput{
		Targets:      []TargetInput{{URL: "https://secure.corp.internal/", RequireCSP: &reqCSP}},
		ReportFormat: "json",
	}
	rawIn, _ := json.Marshal(in)
	var stdout, stderr bytes.Buffer
	if code := vraxter.Execute(host.Context(), bytes.NewReader(rawIn), &stdout, &stderr, runAudit); code != vraxter.ExitCodeOK {
		t.Fatalf("expected ExitCodeOK, got %d", code)
	}
	var out AuditOutput
	_ = json.Unmarshal(stdout.Bytes(), &out)
	if out.OverallSeverity != "PASS" || out.Summary.Passed != 1 {
		t.Fatalf("expected PASS, got %+v", out)
	}
}

func TestHTTPSecurityAuditUsesHEADPrimary(t *testing.T) {
	host := mock.NewHost()
	host.OnHTTP("HEAD", "https://large-site.example", vraxter.HTTPResponse{
		StatusCode: 200,
		Headers: map[string]string{
			"strict-transport-security": "max-age=31536000; includeSubDomains",
			"content-security-policy":   "default-src 'self'; frame-ancestors 'none'",
			"x-content-type-options":    "nosniff",
		},
	}, nil)
	in := AuditInput{
		Targets:      []TargetInput{{URL: "https://large-site.example"}},
		ReportFormat: "json",
	}
	rawIn, _ := json.Marshal(in)
	var stdout, stderr bytes.Buffer
	if code := vraxter.Execute(host.Context(), bytes.NewReader(rawIn), &stdout, &stderr, runAudit); code != vraxter.ExitCodeOK {
		t.Fatalf("expected ExitCodeOK on HEAD-only target, got %d (stderr=%s)", code, stderr.String())
	}
	var out AuditOutput
	_ = json.Unmarshal(stdout.Bytes(), &out)
	if out.OverallSeverity != "PASS" || out.Summary.Passed != 1 {
		t.Fatalf("expected PASS via HEAD probe, got %+v", out)
	}
}
