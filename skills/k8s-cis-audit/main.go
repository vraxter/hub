// Command k8s-cis-audit is a 100% Zero-Egress (network_mode: none) Vraxter WASM
// skill auditing Kubernetes YAML/JSON manifests against CIS Benchmark controls
// and emitting SHA-256 JSON and Markdown compliance dossiers.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"

	vraxter "github.com/vraxter/sdks/go"
)

type ManifestInput struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

type AuditInput struct {
	Manifests           []ManifestInput `json:"manifests"`
	StrictDigests       bool            `json:"strict_digests,omitempty"`
	ForbiddenRegistries []string        `json:"forbidden_registries,omitempty"`
	ReportFormat        string          `json:"report_format,omitempty"`
}

func (in AuditInput) Validate() error {
	if len(in.Manifests) == 0 || len(in.Manifests) > 64 {
		return fmt.Errorf("%w: manifests must contain 1..64 documents", vraxter.ErrInvalidInput)
	}
	switch strings.ToLower(strings.TrimSpace(in.ReportFormat)) {
	case "", "json", "markdown", "both":
	default:
		return fmt.Errorf("%w: report_format must be json, markdown, or both", vraxter.ErrInvalidInput)
	}
	for i, m := range in.Manifests {
		if err := vraxter.RequireNonEmpty(fmt.Sprintf("manifests[%d].name", i), m.Name); err != nil {
			return err
		}
		if len(m.Content) > 262144 {
			return fmt.Errorf("%w: manifests[%d].content exceeds 256 KiB cap", vraxter.ErrInvalidInput, i)
		}
	}
	return nil
}

type AuditSummary struct {
	TotalManifests int `json:"total_manifests"`
	TotalResources int `json:"total_resources"`
	TotalFindings  int `json:"total_findings"`
	Failed         int `json:"failed"`
	Warned         int `json:"warned"`
}

type K8sFinding struct {
	ControlID   string `json:"control_id"`
	Severity    string `json:"severity"`
	Resource    string `json:"resource"`
	Container   string `json:"container,omitempty"`
	Message     string `json:"message"`
	Remediation string `json:"remediation"`
}

type AuditOutput struct {
	Skill           string             `json:"skill"`
	OverallSeverity string             `json:"overall_severity"`
	AuditedAt       string             `json:"audited_at"`
	Summary         AuditSummary       `json:"summary"`
	Findings        []K8sFinding       `json:"findings"`
	Artifacts       []vraxter.Artifact `json:"artifacts"`
}

func runAudit(ctx vraxter.Context, in AuditInput) (AuditOutput, error) {
	out := AuditOutput{
		Skill:           "k8s-cis-audit",
		OverallSeverity: "PASS",
		AuditedAt:       ctx.Now().UTC().Format("2006-01-02T15:04:05Z"),
		Summary:         AuditSummary{TotalManifests: len(in.Manifests)},
		Findings:        make([]K8sFinding, 0),
		Artifacts:       make([]vraxter.Artifact, 0, 2),
	}

	for _, mf := range in.Manifests {
		dec := yaml.NewDecoder(bytes.NewReader([]byte(mf.Content)))
		for {
			var doc map[string]any
			err := dec.Decode(&doc)
			if err == io.EOF {
				break
			}
			if err != nil {
				out.Findings = append(out.Findings, K8sFinding{
					ControlID: "K8S-PARSE", Severity: "FAIL", Resource: mf.Name,
					Message:     "Failed parsing YAML/JSON Kubernetes manifest: " + err.Error(),
					Remediation: "Fix YAML/JSON syntax before cluster admission.",
				})
				out.Summary.Failed++
				out.Summary.TotalFindings++
				out.OverallSeverity = "FAIL"
				break
			}
			if len(doc) == 0 {
				continue
			}
			out.Summary.TotalResources++
			for _, f := range auditK8sObject(mf.Name, doc, in) {
				out.Findings = append(out.Findings, f)
				out.Summary.TotalFindings++
				if f.Severity == "FAIL" {
					out.Summary.Failed++
					out.OverallSeverity = "FAIL"
				} else {
					out.Summary.Warned++
					if out.OverallSeverity == "PASS" {
						out.OverallSeverity = "WARN"
					}
				}
			}
		}
	}

	format := strings.ToLower(strings.TrimSpace(in.ReportFormat))
	if format == "" {
		format = "both"
	}
	if format == "json" || format == "both" {
		raw, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return AuditOutput{}, err
		}
		art, err := ctx.FS().EmitArtifact("k8s-cis-audit-report.json", "application/json", append(raw, '\n'))
		if err != nil {
			return AuditOutput{}, err
		}
		out.Artifacts = append(out.Artifacts, art)
	}
	if format == "markdown" || format == "both" {
		art, err := ctx.FS().EmitArtifact("k8s-cis-audit-report.md", "text/markdown; charset=utf-8", []byte(renderMarkdown(out)))
		if err != nil {
			return AuditOutput{}, err
		}
		out.Artifacts = append(out.Artifacts, art)
	}
	return out, nil
}

func renderMarkdown(out AuditOutput) string {
	var b strings.Builder
	b.WriteString("# Kubernetes CIS Hardening Audit Report (Zero-Egress)\n\n")
	b.WriteString(fmt.Sprintf("- **Audited At (UTC):** `%s`\n", out.AuditedAt))
	b.WriteString(fmt.Sprintf("- **Overall Severity:** `%s`\n", out.OverallSeverity))
	b.WriteString(fmt.Sprintf("- **Scope:** %d manifest(s), %d resource(s) | **Findings:** %d (%d FAIL, %d WARN)\n\n",
		out.Summary.TotalManifests, out.Summary.TotalResources, out.Summary.TotalFindings, out.Summary.Failed, out.Summary.Warned))
	if len(out.Findings) == 0 {
		b.WriteString("All audited Kubernetes resources satisfied CIS hardening controls.\n")
		return b.String()
	}
	b.WriteString("| Control | Severity | Resource | Container | Finding | Remediation |\n")
	b.WriteString("| :--- | :---: | :--- | :--- | :--- | :--- |\n")
	for _, f := range out.Findings {
		b.WriteString(fmt.Sprintf("| `%s` | **%s** | `%s` | `%s` | %s | %s |\n",
			f.ControlID, f.Severity, f.Resource, f.Container, f.Message, f.Remediation))
	}
	return b.String()
}

func main() {
	vraxter.Run(runAudit)
}
