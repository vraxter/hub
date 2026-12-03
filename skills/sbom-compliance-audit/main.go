// Command sbom-compliance-audit is a 100% Zero-Egress (network_mode: none)
// Vraxter WASM skill auditing CycloneDX and SPDX JSON SBOMs for EU CRA, DORA,
// and EO 14028 compliance, emitting SHA-256 JSON and Markdown audit reports.
package main

import (
	"encoding/json"
	"fmt"
	"strings"

	vraxter "github.com/vraxter/sdks/go"
)

var defaultDeniedLicenses = []string{
	"AGPL-3.0-only", "AGPL-3.0-or-later", "AGPL-3.0",
	"GPL-3.0-only", "GPL-3.0-or-later", "GPL-2.0-only",
}

type AuditInput struct {
	SBOMJSON        string   `json:"sbom_json"`
	DeniedLicenses  []string `json:"denied_licenses,omitempty"`
	BlockedPackages []string `json:"blocked_packages,omitempty"`
	RequireHashes   *bool    `json:"require_hashes,omitempty"`
	RequirePURL     *bool    `json:"require_purl,omitempty"`
	ReportFormat    string   `json:"report_format,omitempty"`
}

func (in AuditInput) Validate() error {
	if err := vraxter.RequireNonEmpty("sbom_json", in.SBOMJSON); err != nil {
		return err
	}
	if len(in.SBOMJSON) > 262144 {
		return fmt.Errorf("%w: sbom_json exceeds 256 KiB cap", vraxter.ErrInvalidInput)
	}
	switch strings.ToLower(strings.TrimSpace(in.ReportFormat)) {
	case "", "json", "markdown", "both":
	default:
		return fmt.Errorf("%w: report_format must be json, markdown, or both", vraxter.ErrInvalidInput)
	}
	return nil
}

type AuditSummary struct {
	TotalComponents    int `json:"total_components"`
	HashedComponents   int `json:"hashed_components"`
	LicensedComponents int `json:"licensed_components"`
	TotalFindings      int `json:"total_findings"`
	Failed             int `json:"failed"`
	Warned             int `json:"warned"`
}

type SBOMFinding struct {
	ControlID   string `json:"control_id"`
	Severity    string `json:"severity"`
	Component   string `json:"component"`
	Message     string `json:"message"`
	Remediation string `json:"remediation"`
}

type AuditOutput struct {
	Skill           string             `json:"skill"`
	OverallSeverity string             `json:"overall_severity"`
	AuditedAt       string             `json:"audited_at"`
	FormatDetected  string             `json:"format_detected"`
	Summary         AuditSummary       `json:"summary"`
	Findings        []SBOMFinding      `json:"findings"`
	Artifacts       []vraxter.Artifact `json:"artifacts"`
}

func runAudit(ctx vraxter.Context, in AuditInput) (AuditOutput, error) {
	formatName, comps, metaOK, err := parseSBOM([]byte(in.SBOMJSON))
	if err != nil {
		return AuditOutput{}, fmt.Errorf("%w: %v", vraxter.ErrInvalidInput, err)
	}
	reqHashes := in.RequireHashes == nil || *in.RequireHashes
	reqPURL := in.RequirePURL == nil || *in.RequirePURL
	denied := in.DeniedLicenses
	if len(denied) == 0 {
		denied = defaultDeniedLicenses
	}

	out := AuditOutput{
		Skill:           "sbom-compliance-audit",
		OverallSeverity: "PASS",
		AuditedAt:       ctx.Now().UTC().Format("2006-01-02T15:04:05Z"),
		FormatDetected:  formatName,
		Summary:         AuditSummary{TotalComponents: len(comps)},
		Findings:        make([]SBOMFinding, 0),
		Artifacts:       make([]vraxter.Artifact, 0, 2),
	}

	addFinding := func(f SBOMFinding) {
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

	if !metaOK {
		addFinding(SBOMFinding{
			ControlID: "SBOM-001", Severity: "WARN", Component: "<root>",
			Message:     "SBOM root metadata is missing timestamp or primary component identity",
			Remediation: "Populate metadata.timestamp and root component/name per NTIA/EU CRA minimum elements.",
		})
	}

	for _, c := range comps {
		ref := c.Name
		if c.Version != "" {
			ref += "@" + c.Version
		}
		if ref == "" {
			ref = "<unnamed>"
		}

		if c.HasHash {
			out.Summary.HashedComponents++
		} else if reqHashes {
			addFinding(SBOMFinding{
				ControlID: "SBOM-002", Severity: "FAIL", Component: ref,
				Message:     "Component lacks a cryptographic digest (SHA-256/SHA-512)",
				Remediation: "Generate SBOM from lockfiles/artifacts with cryptographic hashes enabled.",
			})
		}

		vLow := strings.ToLower(c.Version)
		if vLow == "" || vLow == "latest" || strings.ContainsAny(vLow, "*^~") {
			addFinding(SBOMFinding{
				ControlID: "SBOM-003", Severity: "FAIL", Component: ref,
				Message:     fmt.Sprintf("Component version %q is missing or unpinned", c.Version),
				Remediation: "Pin exact immutable component versions in build lockfiles.",
			})
		}
		if reqPURL && c.PURL == "" {
			addFinding(SBOMFinding{
				ControlID: "SBOM-003", Severity: "WARN", Component: ref,
				Message:     "Component is missing a Package URL (purl) identifier",
				Remediation: "Include canonical purl coordinates for deterministic vulnerability correlation.",
			})
		}

		if len(c.Licenses) == 0 {
			addFinding(SBOMFinding{
				ControlID: "SBOM-004", Severity: "WARN", Component: ref,
				Message:     "Component has no declared or concluded SPDX license",
				Remediation: "Audit upstream package licensing and record SPDX identifiers.",
			})
		} else {
			out.Summary.LicensedComponents++
			for _, lic := range c.Licenses {
				if matchesDeniedLicense(lic, denied) {
					addFinding(SBOMFinding{
						ControlID: "SBOM-004", Severity: "FAIL", Component: ref,
						Message:     fmt.Sprintf("Component uses policy-denied license %q", lic),
						Remediation: "Replace component or obtain legal exception under corporate OSS license policy.",
					})
				}
			}
		}

		for _, blocked := range in.BlockedPackages {
			b := strings.ToLower(strings.TrimSpace(blocked))
			if b != "" && (strings.EqualFold(ref, b) || strings.EqualFold(c.Name, b) || (c.PURL != "" && strings.Contains(strings.ToLower(c.PURL), b))) {
				addFinding(SBOMFinding{
					ControlID: "SBOM-005", Severity: "FAIL", Component: ref,
					Message:     fmt.Sprintf("Component matches offline blocked advisory rule %q", blocked),
					Remediation: "Upgrade or remove the blocked package before production release.",
				})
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
		art, err := ctx.FS().EmitArtifact("sbom-compliance-report.json", "application/json", append(raw, '\n'))
		if err != nil {
			return AuditOutput{}, err
		}
		out.Artifacts = append(out.Artifacts, art)
	}
	if format == "markdown" || format == "both" {
		art, err := ctx.FS().EmitArtifact("sbom-compliance-report.md", "text/markdown; charset=utf-8", []byte(renderMarkdown(out)))
		if err != nil {
			return AuditOutput{}, err
		}
		out.Artifacts = append(out.Artifacts, art)
	}
	return out, nil
}

func matchesDeniedLicense(lic string, denied []string) bool {
	upper := strings.ToUpper(strings.TrimSpace(lic))
	for _, d := range denied {
		if d != "" && strings.Contains(upper, strings.ToUpper(strings.TrimSpace(d))) {
			return true
		}
	}
	return false
}

func renderMarkdown(out AuditOutput) string {
	var b strings.Builder
	b.WriteString("# SBOM Supply-Chain Compliance Report (Zero-Egress)\n\n")
	b.WriteString(fmt.Sprintf("- **Audited At (UTC):** `%s`\n", out.AuditedAt))
	b.WriteString(fmt.Sprintf("- **Format:** `%s` | **Overall Severity:** `%s`\n", out.FormatDetected, out.OverallSeverity))
	b.WriteString(fmt.Sprintf("- **Components:** %d total | %d hashed | %d licensed | **Findings:** %d (%d FAIL, %d WARN)\n\n",
		out.Summary.TotalComponents, out.Summary.HashedComponents, out.Summary.LicensedComponents,
		out.Summary.TotalFindings, out.Summary.Failed, out.Summary.Warned))
	if len(out.Findings) == 0 {
		b.WriteString("All SBOM components satisfied supply-chain integrity and license controls.\n")
		return b.String()
	}
	b.WriteString("| Control | Severity | Component | Finding | Remediation |\n")
	b.WriteString("| :--- | :---: | :--- | :--- | :--- |\n")
	for _, f := range out.Findings {
		b.WriteString(fmt.Sprintf("| `%s` | **%s** | `%s` | %s | %s |\n",
			f.ControlID, f.Severity, f.Component, f.Message, f.Remediation))
	}
	return b.String()
}

func main() {
	vraxter.Run(runAudit)
}
