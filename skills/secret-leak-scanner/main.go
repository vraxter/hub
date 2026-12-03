// Command secret-leak-scanner is a 100% Zero-Egress (network_mode: none)
// Vraxter WASM compliance skill that scans configs, diffs, and logs for leaked
// credentials using deterministic rules + Shannon entropy and emits strictly
// redacted SHA-256 JSON and Markdown audit artifacts.
package main

import (
	"encoding/json"
	"fmt"
	"strings"

	vraxter "github.com/vraxter/sdks/go"
)

const (
	defaultMinEntropy  = 4.2
	defaultMaxFindings = 100
)

type DocumentInput struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

type ScanInput struct {
	Documents         []DocumentInput `json:"documents"`
	MinEntropy        float64         `json:"min_entropy,omitempty"`
	MaxFindings       int             `json:"max_findings,omitempty"`
	AllowlistPatterns []string        `json:"allowlist_patterns,omitempty"`
	ReportFormat      string          `json:"report_format,omitempty"`
}

func (in ScanInput) Validate() error {
	if len(in.Documents) == 0 || len(in.Documents) > 64 {
		return fmt.Errorf("%w: documents must contain 1..64 items", vraxter.ErrInvalidInput)
	}
	if in.MinEntropy != 0 && (in.MinEntropy < 3.0 || in.MinEntropy > 6.0) {
		return fmt.Errorf("%w: min_entropy must be between 3.0 and 6.0", vraxter.ErrInvalidInput)
	}
	if in.MaxFindings != 0 {
		if err := vraxter.RequireRange("max_findings", in.MaxFindings, 1, 500); err != nil {
			return err
		}
	}
	switch strings.ToLower(strings.TrimSpace(in.ReportFormat)) {
	case "", "json", "markdown", "both":
	default:
		return fmt.Errorf("%w: report_format must be json, markdown, or both", vraxter.ErrInvalidInput)
	}
	for i, d := range in.Documents {
		if err := vraxter.RequireNonEmpty(fmt.Sprintf("documents[%d].name", i), d.Name); err != nil {
			return err
		}
		if len(d.Content) > 262144 {
			return fmt.Errorf("%w: documents[%d].content exceeds 256 KiB cap", vraxter.ErrInvalidInput, i)
		}
	}
	return nil
}

type ScanSummary struct {
	TotalDocuments int  `json:"total_documents"`
	ScannedLines   int  `json:"scanned_lines"`
	TotalFindings  int  `json:"total_findings"`
	HighFindings   int  `json:"high_findings"`
	WarnFindings   int  `json:"warn_findings"`
	Truncated      bool `json:"truncated,omitempty"`
}

type SecretFinding struct {
	ControlID          string  `json:"control_id"`
	RuleName           string  `json:"rule_name"`
	Severity           string  `json:"severity"`
	Document           string  `json:"document"`
	Line               int     `json:"line"`
	RedactedPreview    string  `json:"redacted_preview"`
	SecretSHA256Prefix string  `json:"secret_sha256_prefix"`
	Entropy            float64 `json:"entropy,omitempty"`
	Remediation        string  `json:"remediation"`
}

type ScanOutput struct {
	Skill           string             `json:"skill"`
	OverallSeverity string             `json:"overall_severity"`
	AuditedAt       string             `json:"audited_at"`
	Summary         ScanSummary        `json:"summary"`
	Findings        []SecretFinding    `json:"findings"`
	Artifacts       []vraxter.Artifact `json:"artifacts"`
}

func runScan(ctx vraxter.Context, in ScanInput) (ScanOutput, error) {
	minEnt := in.MinEntropy
	if minEnt <= 0 {
		minEnt = defaultMinEntropy
	}
	maxFindings := in.MaxFindings
	if maxFindings <= 0 {
		maxFindings = defaultMaxFindings
	}

	out := ScanOutput{
		Skill:           "secret-leak-scanner",
		OverallSeverity: "PASS",
		AuditedAt:       ctx.Now().UTC().Format("2006-01-02T15:04:05Z"),
		Summary:         ScanSummary{TotalDocuments: len(in.Documents)},
		Findings:        make([]SecretFinding, 0),
		Artifacts:       make([]vraxter.Artifact, 0, 2),
	}

	seen := make(map[string]struct{})
	addFinding := func(f SecretFinding) bool {
		key := fmt.Sprintf("%s|%d|%s|%s", f.Document, f.Line, f.ControlID, f.SecretSHA256Prefix)
		if _, dup := seen[key]; dup {
			return true
		}
		if len(out.Findings) >= maxFindings {
			out.Summary.Truncated = true
			return false
		}
		seen[key] = struct{}{}
		out.Findings = append(out.Findings, f)
		out.Summary.TotalFindings++
		if f.Severity == "FAIL" {
			out.Summary.HighFindings++
			out.OverallSeverity = "FAIL"
		} else {
			out.Summary.WarnFindings++
			if out.OverallSeverity == "PASS" {
				out.OverallSeverity = "WARN"
			}
		}
		return true
	}

	for _, doc := range in.Documents {
		lines := strings.Split(doc.Content, "\n")
		out.Summary.ScannedLines += len(lines)
		for lineIdx, line := range lines {
			lineNum := lineIdx + 1
			matchedStatic := false
			for _, rule := range staticRules {
				for _, m := range rule.re.FindAllString(line, -1) {
					if isPlaceholderOrAllowed(m, in.AllowlistPatterns) {
						continue
					}
					matchedStatic = true
					if !addFinding(SecretFinding{
						ControlID:          rule.controlID,
						RuleName:           rule.name,
						Severity:           rule.severity,
						Document:           doc.Name,
						Line:               lineNum,
						RedactedPreview:    redactSecret(m),
						SecretSHA256Prefix: secretHashPrefix(m),
						Entropy:            shannonEntropy(m),
						Remediation:        rule.remediation,
					}) {
						break
					}
				}
			}
			if matchedStatic {
				continue
			}
			for _, sub := range genericAssignRe.FindAllStringSubmatch(line, -1) {
				if len(sub) < 2 {
					continue
				}
				candidate := sub[1]
				if isPlaceholderOrAllowed(candidate, in.AllowlistPatterns) {
					continue
				}
				ent := shannonEntropy(candidate)
				if ent < minEnt {
					continue
				}
				addFinding(SecretFinding{
					ControlID:          "SEC-ENTROPY-001",
					RuleName:           "High-Entropy Assigned Secret",
					Severity:           "WARN",
					Document:           doc.Name,
					Line:               lineNum,
					RedactedPreview:    redactSecret(candidate),
					SecretSHA256Prefix: secretHashPrefix(candidate),
					Entropy:            ent,
					Remediation:        "Verify whether this high-entropy value is a live credential and migrate it to encrypted SecretStore.",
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
			return ScanOutput{}, err
		}
		art, err := ctx.FS().EmitArtifact("secret-leak-report.json", "application/json", append(raw, '\n'))
		if err != nil {
			return ScanOutput{}, err
		}
		out.Artifacts = append(out.Artifacts, art)
	}
	if format == "markdown" || format == "both" {
		md := renderMarkdownReport(out)
		art, err := ctx.FS().EmitArtifact("secret-leak-report.md", "text/markdown; charset=utf-8", []byte(md))
		if err != nil {
			return ScanOutput{}, err
		}
		out.Artifacts = append(out.Artifacts, art)
	}
	return out, nil
}

func renderMarkdownReport(out ScanOutput) string {
	var b strings.Builder
	b.WriteString("# Secret Leak Compliance Report (Zero-Egress)\n\n")
	b.WriteString(fmt.Sprintf("- **Audited At (UTC):** `%s`\n", out.AuditedAt))
	b.WriteString(fmt.Sprintf("- **Overall Severity:** `%s`\n", out.OverallSeverity))
	b.WriteString(fmt.Sprintf("- **Coverage:** %d document(s), %d line(s) | **Findings:** %d (%d FAIL, %d WARN)\n\n",
		out.Summary.TotalDocuments, out.Summary.ScannedLines, out.Summary.TotalFindings, out.Summary.HighFindings, out.Summary.WarnFindings))
	if len(out.Findings) == 0 {
		b.WriteString("No leaked credentials or high-entropy secrets detected.\n")
		return b.String()
	}
	b.WriteString("| Control | Severity | Document:Line | Redacted Preview | SHA-256 Prefix | Remediation |\n")
	b.WriteString("| :--- | :---: | :--- | :--- | :--- | :--- |\n")
	for _, f := range out.Findings {
		b.WriteString(fmt.Sprintf("| `%s` | **%s** | `%s:%d` | `%s` | `%s` | %s |\n",
			f.ControlID, f.Severity, f.Document, f.Line, f.RedactedPreview, f.SecretSHA256Prefix, f.Remediation))
	}
	return b.String()
}

func main() {
	vraxter.Run(runScan)
}
