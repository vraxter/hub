package main

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	vraxter "github.com/vraxter/sdks/go"
	"github.com/vraxter/sdks/go/mock"
)

func TestSBOMAuditDetectsDeniedLicenseMissingHashAndBlockedPkg(t *testing.T) {
	host := mock.NewHost()
	host.SetClock(time.Date(2026, 12, 3, 1, 0, 0, 0, time.UTC))

	sbom := `{
	  "bomFormat": "CycloneDX",
	  "specVersion": "1.5",
	  "metadata": { "timestamp": "2026-12-01T00:00:00Z", "component": { "name": "core-api" } },
	  "components": [
	    {
	      "name": "log4j-core",
	      "version": "2.14.1",
	      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
	      "licenses": [{ "license": { "id": "AGPL-3.0-only" } }]
	    }
	  ]
	}`
	in := AuditInput{
		SBOMJSON:        sbom,
		BlockedPackages: []string{"log4j-core@2.14.1"},
		ReportFormat:    "both",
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
	// Missing hash + denied AGPL license + blocked package = 3 FAIL findings
	if out.OverallSeverity != "FAIL" || out.Summary.Failed != 3 {
		t.Fatalf("expected FAIL with 3 failed findings, got %+v (%+v)", out.Summary, out.Findings)
	}
	if len(out.Artifacts) != 2 {
		t.Fatalf("expected 2 artifacts, got %d", len(out.Artifacts))
	}
}

func TestSBOMAuditCleanSPDXPasses(t *testing.T) {
	host := mock.NewHost()
	spdx := `{
	  "spdxVersion": "SPDX-2.3",
	  "name": "vraxter-gateway",
	  "creationInfo": { "created": "2026-12-01T00:00:00Z" },
	  "packages": [
	    {
	      "name": "wazero",
	      "versionInfo": "1.11.0",
	      "licenseConcluded": "Apache-2.0",
	      "checksums": [{ "algorithm": "SHA256", "checksumValue": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }],
	      "externalRefs": [{ "referenceType": "purl", "referenceLocator": "pkg:golang/github.com/tetratelabs/wazero@v1.11.0" }]
	    }
	  ]
	}`
	in := AuditInput{SBOMJSON: spdx, ReportFormat: "json"}
	rawIn, _ := json.Marshal(in)
	var stdout, stderr bytes.Buffer
	if code := vraxter.Execute(host.Context(), bytes.NewReader(rawIn), &stdout, &stderr, runAudit); code != vraxter.ExitCodeOK {
		t.Fatalf("expected ExitCodeOK, got %d", code)
	}
	var out AuditOutput
	_ = json.Unmarshal(stdout.Bytes(), &out)
	if out.OverallSeverity != "PASS" || out.Summary.TotalFindings != 0 {
		t.Fatalf("expected PASS with 0 findings, got %+v", out)
	}
}
