// Command http-security-audit is a read-only OWASP & PCI-DSS 4.0 Vraxter WASM
// skill auditing HTTP security headers, CORS, cookies, banner leakage, and
// opt-in exposed sensitive paths through NetShield allowlisted HTTP.
package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	vraxter "github.com/vraxter/sdks/go"
)

type TargetInput struct {
	URL                 string `json:"url"`
	CheckSensitivePaths bool   `json:"check_sensitive_paths,omitempty"`
	RequireHSTS         *bool  `json:"require_hsts,omitempty"`
	RequireCSP          *bool  `json:"require_csp,omitempty"`
}

type AuditInput struct {
	Targets      []TargetInput `json:"targets"`
	ReportFormat string        `json:"report_format,omitempty"`
}

func (in AuditInput) Validate() error {
	if len(in.Targets) == 0 || len(in.Targets) > 32 {
		return fmt.Errorf("%w: targets must contain 1..32 URLs", vraxter.ErrInvalidInput)
	}
	switch strings.ToLower(strings.TrimSpace(in.ReportFormat)) {
	case "", "json", "markdown", "both":
	default:
		return fmt.Errorf("%w: report_format must be json, markdown, or both", vraxter.ErrInvalidInput)
	}
	for i, t := range in.Targets {
		u, err := url.Parse(strings.TrimSpace(t.URL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%w: targets[%d].url must be a valid http(s) URL", vraxter.ErrInvalidInput, i)
		}
	}
	return nil
}

type HTTPFinding struct {
	ControlID   string `json:"control_id"`
	Severity    string `json:"severity"`
	Message     string `json:"message"`
	Remediation string `json:"remediation"`
}

type TargetResult struct {
	URL        string        `json:"url"`
	Severity   string        `json:"severity"`
	StatusCode int           `json:"status_code"`
	Findings   []HTTPFinding `json:"findings"`
}

type AuditSummary struct {
	TotalTargets int `json:"total_targets"`
	Passed       int `json:"passed"`
	Warned       int `json:"warned"`
	Failed       int `json:"failed"`
}

type AuditOutput struct {
	Skill           string             `json:"skill"`
	OverallSeverity string             `json:"overall_severity"`
	AuditedAt       string             `json:"audited_at"`
	Summary         AuditSummary       `json:"summary"`
	Results         []TargetResult     `json:"results"`
	Artifacts       []vraxter.Artifact `json:"artifacts"`
}

func runAudit(ctx vraxter.Context, in AuditInput) (AuditOutput, error) {
	out := AuditOutput{
		Skill:           "http-security-audit",
		OverallSeverity: "PASS",
		AuditedAt:       ctx.Now().UTC().Format("2006-01-02T15:04:05Z"),
		Summary:         AuditSummary{TotalTargets: len(in.Targets)},
		Results:         make([]TargetResult, 0, len(in.Targets)),
		Artifacts:       make([]vraxter.Artifact, 0, 2),
	}

	for _, t := range in.Targets {
		res := evaluateHTTPTarget(ctx, t)
		out.Results = append(out.Results, res)
		switch res.Severity {
		case "FAIL":
			out.Summary.Failed++
			out.OverallSeverity = "FAIL"
		case "WARN":
			out.Summary.Warned++
			if out.OverallSeverity == "PASS" {
				out.OverallSeverity = "WARN"
			}
		default:
			out.Summary.Passed++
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
		art, err := ctx.FS().EmitArtifact("http-security-audit-report.json", "application/json", append(raw, '\n'))
		if err != nil {
			return AuditOutput{}, err
		}
		out.Artifacts = append(out.Artifacts, art)
	}
	if format == "markdown" || format == "both" {
		art, err := ctx.FS().EmitArtifact("http-security-audit-report.md", "text/markdown; charset=utf-8", []byte(renderMarkdown(out)))
		if err != nil {
			return AuditOutput{}, err
		}
		out.Artifacts = append(out.Artifacts, art)
	}
	return out, nil
}

func renderMarkdown(out AuditOutput) string {
	var b strings.Builder
	b.WriteString("# HTTP Security Posture Audit Report\n\n")
	b.WriteString(fmt.Sprintf("- **Audited At (UTC):** `%s`\n", out.AuditedAt))
	b.WriteString(fmt.Sprintf("- **Overall Severity:** `%s`\n", out.OverallSeverity))
	b.WriteString(fmt.Sprintf("- **Targets:** %d total | %d PASS | %d WARN | %d FAIL\n\n",
		out.Summary.TotalTargets, out.Summary.Passed, out.Summary.Warned, out.Summary.Failed))
	for _, r := range out.Results {
		b.WriteString(fmt.Sprintf("## `%s` — **%s** (HTTP %d)\n\n", r.URL, r.Severity, r.StatusCode))
		if len(r.Findings) == 0 {
			b.WriteString("All HTTP security controls passed.\n\n")
			continue
		}
		b.WriteString("| Control | Severity | Finding | Remediation |\n")
		b.WriteString("| :--- | :---: | :--- | :--- |\n")
		for _, f := range r.Findings {
			b.WriteString(fmt.Sprintf("| `%s` | **%s** | %s | %s |\n", f.ControlID, f.Severity, f.Message, f.Remediation))
		}
		b.WriteString("\n")
	}
	return b.String()
}

func main() {
	vraxter.Run(runAudit)
}
