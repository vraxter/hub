package main

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	vraxter "github.com/vraxter/sdks/go"
	"github.com/vraxter/sdks/go/mock"
)

func TestK8sCISAuditCatchesInsecureWorkloadAndWildcardRBAC(t *testing.T) {
	host := mock.NewHost()
	host.SetClock(time.Date(2026, 12, 3, 1, 0, 0, 0, time.UTC))

	yamlDoc := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: insecure-api
  namespace: prod
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: app
          image: nginx:latest
          securityContext:
            privileged: true
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: overly-broad
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
`
	in := AuditInput{
		Manifests:    []ManifestInput{{Name: "deploy.yaml", Content: yamlDoc}},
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
	if out.OverallSeverity != "FAIL" || out.Summary.TotalResources != 2 || out.Summary.Failed < 4 {
		t.Fatalf("expected FAIL across 2 resources, got %+v", out.Summary)
	}
	if len(out.Artifacts) != 2 {
		t.Fatalf("expected 2 artifacts, got %d", len(out.Artifacts))
	}
}

func TestK8sCISAuditHardenedDeploymentPasses(t *testing.T) {
	host := mock.NewHost()
	hardened := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
      containers:
        - name: api
          image: registry.internal/payments@sha256:abcdef0123456789
          securityContext:
            runAsNonRoot: true
            runAsUser: 10001
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
`
	in := AuditInput{
		Manifests:     []ManifestInput{{Name: "hardened.yaml", Content: hardened}},
		StrictDigests: true,
		ReportFormat:  "json",
	}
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
