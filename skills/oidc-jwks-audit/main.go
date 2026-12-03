// Command oidc-jwks-audit is a read-only OpenID Connect Discovery and JWKS
// security posture skill verifying HTTPS endpoints, PKCE S256, implicit grant
// restrictions, signing algorithms, RSA key size, and private JWK leakage.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	vraxter "github.com/vraxter/sdks/go"
)

type AuditInput struct {
	IssuerURL           string `json:"issuer_url"`
	MinRSABits          int    `json:"min_rsa_bits,omitempty"`
	RequirePKCES256     *bool  `json:"require_pkce_s256,omitempty"`
	ForbidImplicitGrant *bool  `json:"forbid_implicit_grant,omitempty"`
	ReportFormat        string `json:"report_format,omitempty"`
}

func (in AuditInput) Validate() error {
	u, err := url.Parse(strings.TrimSpace(in.IssuerURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: issuer_url must be a valid http(s) URL", vraxter.ErrInvalidInput)
	}
	if in.MinRSABits != 0 {
		if err := vraxter.RequireRange("min_rsa_bits", in.MinRSABits, 1024, 8192); err != nil {
			return err
		}
	}
	switch strings.ToLower(strings.TrimSpace(in.ReportFormat)) {
	case "", "json", "markdown", "both":
	default:
		return fmt.Errorf("%w: report_format must be json, markdown, or both", vraxter.ErrInvalidInput)
	}
	return nil
}

type OIDCFinding struct {
	ControlID   string `json:"control_id"`
	Severity    string `json:"severity"`
	Message     string `json:"message"`
	Remediation string `json:"remediation"`
}

type AuditOutput struct {
	Skill           string             `json:"skill"`
	OverallSeverity string             `json:"overall_severity"`
	AuditedAt       string             `json:"audited_at"`
	IssuerURL       string             `json:"issuer_url"`
	JWKSURI         string             `json:"jwks_uri,omitempty"`
	JWKSKeyCount    int                `json:"jwks_key_count"`
	Findings        []OIDCFinding      `json:"findings"`
	Artifacts       []vraxter.Artifact `json:"artifacts"`
}

type oidcDiscovery struct {
	Issuer                   string   `json:"issuer"`
	AuthorizationEndpoint    string   `json:"authorization_endpoint"`
	TokenEndpoint            string   `json:"token_endpoint"`
	JWKSURI                  string   `json:"jwks_uri"`
	ResponseTypesSupported   []string `json:"response_types_supported"`
	IDTokenSigningAlgs       []string `json:"id_token_signing_alg_values_supported"`
	CodeChallengeMethodsSupp []string `json:"code_challenge_methods_supported"`
}

type jwksDoc struct {
	Keys []map[string]any `json:"keys"`
}

func runAudit(ctx vraxter.Context, in AuditInput) (AuditOutput, error) {
	issuer := strings.TrimRight(strings.TrimSpace(in.IssuerURL), "/")
	minRSA := in.MinRSABits
	if minRSA <= 0 {
		minRSA = 2048
	}
	reqPKCE := in.RequirePKCES256 == nil || *in.RequirePKCES256
	forbidImplicit := in.ForbidImplicitGrant == nil || *in.ForbidImplicitGrant

	out := AuditOutput{
		Skill:           "oidc-jwks-audit",
		OverallSeverity: "PASS",
		AuditedAt:       ctx.Now().UTC().Format("2006-01-02T15:04:05Z"),
		IssuerURL:       issuer,
		Findings:        make([]OIDCFinding, 0),
		Artifacts:       make([]vraxter.Artifact, 0, 2),
	}
	add := func(f OIDCFinding) {
		out.Findings = append(out.Findings, f)
		if f.Severity == "FAIL" {
			out.OverallSeverity = "FAIL"
		} else if out.OverallSeverity == "PASS" {
			out.OverallSeverity = "WARN"
		}
	}

	discURL := issuer + "/.well-known/openid-configuration"
	resp, err := ctx.HTTP().Do(vraxter.HTTPRequest{Method: "GET", URL: discURL})
	if err != nil || resp.StatusCode != 200 {
		msg := fmt.Sprintf("Failed fetching OIDC discovery %s", discURL)
		if err != nil {
			msg += ": " + err.Error()
		} else {
			msg += fmt.Sprintf(" (HTTP %d)", resp.StatusCode)
		}
		add(OIDCFinding{
			ControlID: "OIDC-000", Severity: "FAIL", Message: msg,
			Remediation: "Verify IdP availability, discovery URL, and NetShield allowlist.",
		})
		return finalizeReports(ctx, in, out)
	}

	var disc oidcDiscovery
	if err := json.Unmarshal([]byte(resp.Body), &disc); err != nil {
		add(OIDCFinding{
			ControlID: "OIDC-000", Severity: "FAIL",
			Message:     "Malformed OIDC discovery JSON: " + err.Error(),
			Remediation: "Ensure /.well-known/openid-configuration returns valid RFC 8414 JSON.",
		})
		return finalizeReports(ctx, in, out)
	}
	out.JWKSURI = strings.TrimSpace(disc.JWKSURI)

	// OIDC-001: HTTPS everywhere
	for name, endpoint := range map[string]string{
		"issuer":                 disc.Issuer,
		"authorization_endpoint": disc.AuthorizationEndpoint,
		"token_endpoint":         disc.TokenEndpoint,
		"jwks_uri":               disc.JWKSURI,
	} {
		ep := strings.TrimSpace(endpoint)
		if ep != "" && !strings.HasPrefix(strings.ToLower(ep), "https://") {
			add(OIDCFinding{
				ControlID: "OIDC-001", Severity: "FAIL",
				Message:     fmt.Sprintf("OIDC %s is not HTTPS: %q", name, ep),
				Remediation: "Serve all OIDC/OAuth2 endpoints exclusively over TLS 1.3 HTTPS.",
			})
		}
	}

	// OIDC-002: PKCE S256
	if reqPKCE && !slices.Contains(disc.CodeChallengeMethodsSupp, "S256") {
		add(OIDCFinding{
			ControlID: "OIDC-002", Severity: "FAIL",
			Message:     "OIDC provider does not advertise PKCE S256 in code_challenge_methods_supported",
			Remediation: "Enable RFC 7636 PKCE with S256 for all authorization code clients.",
		})
	}

	// OIDC-003: Deprecated implicit grant
	if forbidImplicit {
		for _, rt := range disc.ResponseTypesSupported {
			toks := strings.Fields(strings.ToLower(rt))
			if slices.Contains(toks, "token") || slices.Contains(toks, "id_token") {
				add(OIDCFinding{
					ControlID: "OIDC-003", Severity: "WARN",
					Message:     fmt.Sprintf("Deprecated implicit/hybrid response_type %q is enabled", rt),
					Remediation: "Disable implicit grants and standardize on Authorization Code + PKCE (S256).",
				})
				break
			}
		}
	}

	// OIDC-004: Weak signing algorithms
	for _, alg := range disc.IDTokenSigningAlgs {
		up := strings.ToUpper(strings.TrimSpace(alg))
		if up == "NONE" || strings.HasPrefix(up, "HS") {
			add(OIDCFinding{
				ControlID: "OIDC-004", Severity: "FAIL",
				Message:     fmt.Sprintf("Weak or symmetric ID token signing algorithm advertised: %q", alg),
				Remediation: "Restrict id_token_signing_alg_values_supported to asymmetric RS256/ES256/EdDSA.",
			})
		}
	}

	// OIDC-005: JWKS cryptographic hygiene
	if out.JWKSURI != "" {
		jResp, jErr := ctx.HTTP().Do(vraxter.HTTPRequest{Method: "GET", URL: out.JWKSURI})
		if jErr != nil || jResp.StatusCode != 200 {
			add(OIDCFinding{
				ControlID: "OIDC-005", Severity: "FAIL",
				Message:     fmt.Sprintf("Unable to fetch jwks_uri %s", out.JWKSURI),
				Remediation: "Ensure jwks_uri is reachable and covered by NetShield allowlist.",
			})
		} else {
			auditJWKS([]byte(jResp.Body), minRSA, &out, add)
		}
	}

	return finalizeReports(ctx, in, out)
}

func auditJWKS(raw []byte, minRSA int, out *AuditOutput, add func(OIDCFinding)) {
	var doc jwksDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		add(OIDCFinding{
			ControlID: "OIDC-005", Severity: "FAIL",
			Message:     "Malformed JWKS JSON: " + err.Error(),
			Remediation: "Fix JWKS serialization per RFC 7517.",
		})
		return
	}
	out.JWKSKeyCount = len(doc.Keys)
	if len(doc.Keys) == 0 {
		add(OIDCFinding{
			ControlID: "OIDC-005", Severity: "FAIL",
			Message:     "JWKS endpoint published zero signing keys",
			Remediation: "Publish active public signing keys with unique 'kid' identifiers.",
		})
		return
	}
	seenKID := make(map[string]struct{})
	for i, k := range doc.Keys {
		kid, _ := k["kid"].(string)
		kty, _ := k["kty"].(string)
		alg, _ := k["alg"].(string)
		if strings.TrimSpace(kid) == "" {
			add(OIDCFinding{
				ControlID: "OIDC-005", Severity: "WARN",
				Message:     fmt.Sprintf("JWKS key[%d] (%s) is missing a 'kid' identifier", i, kty),
				Remediation: "Assign unique 'kid' values to every published JWK to enable zero-downtime key rotation.",
			})
		} else if _, dup := seenKID[kid]; dup {
			add(OIDCFinding{
				ControlID: "OIDC-005", Severity: "FAIL",
				Message:     fmt.Sprintf("Duplicate JWKS kid %q detected", kid),
				Remediation: "Ensure every active JWK uses a globally unique kid.",
			})
		} else {
			seenKID[kid] = struct{}{}
		}
		// CRITICAL: private key material exposed in public JWKS!
		for _, privField := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
			if _, leaked := k[privField]; leaked {
				add(OIDCFinding{
					ControlID: "OIDC-006", Severity: "FAIL",
					Message:     fmt.Sprintf("CRITICAL: JWKS key[%d] (kid=%q) exposes private/symmetric parameter %q!", i, kid, privField),
					Remediation: "Rotate the compromised signing key immediately and strip all private JWK fields before publication.",
				})
				break
			}
		}
		if strings.EqualFold(alg, "none") || strings.HasPrefix(strings.ToUpper(alg), "HS") {
			add(OIDCFinding{
				ControlID: "OIDC-004", Severity: "FAIL",
				Message:     fmt.Sprintf("JWKS key[%d] (kid=%q) declares disallowed algorithm %q", i, kid, alg),
				Remediation: "Use asymmetric RS256, PS256, ES256, or EdDSA keys only.",
			})
		}
		if strings.EqualFold(kty, "RSA") {
			if nStr, ok := k["n"].(string); ok {
				if modBytes, err := base64.RawURLEncoding.DecodeString(nStr); err == nil {
					bits := len(modBytes) * 8
					if bits < minRSA {
						add(OIDCFinding{
							ControlID: "OIDC-005", Severity: "FAIL",
							Message:     fmt.Sprintf("RSA JWK (kid=%q) modulus is %d bits (minimum required: %d)", kid, bits, minRSA),
							Remediation: fmt.Sprintf("Rotate to RSA >= %d bits or Ed25519/ECDSA P-256.", minRSA),
						})
					}
				}
			}
		}
	}
}

func finalizeReports(ctx vraxter.Context, in AuditInput, out AuditOutput) (AuditOutput, error) {
	format := strings.ToLower(strings.TrimSpace(in.ReportFormat))
	if format == "" {
		format = "both"
	}
	if format == "json" || format == "both" {
		raw, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return AuditOutput{}, err
		}
		art, err := ctx.FS().EmitArtifact("oidc-jwks-audit-report.json", "application/json", append(raw, '\n'))
		if err != nil {
			return AuditOutput{}, err
		}
		out.Artifacts = append(out.Artifacts, art)
	}
	if format == "markdown" || format == "both" {
		var b strings.Builder
		b.WriteString("# OIDC Discovery & JWKS Cryptographic Audit Report\n\n")
		b.WriteString(fmt.Sprintf("- **Issuer:** `%s`\n- **JWKS Keys:** %d\n- **Overall Severity:** `%s`\n- **Audited At (UTC):** `%s`\n\n",
			out.IssuerURL, out.JWKSKeyCount, out.OverallSeverity, out.AuditedAt))
		if len(out.Findings) == 0 {
			b.WriteString("All OIDC discovery and JWKS cryptographic controls passed.\n")
		} else {
			b.WriteString("| Control | Severity | Finding | Remediation |\n| :--- | :---: | :--- | :--- |\n")
			for _, f := range out.Findings {
				b.WriteString(fmt.Sprintf("| `%s` | **%s** | %s | %s |\n", f.ControlID, f.Severity, f.Message, f.Remediation))
			}
		}
		art, err := ctx.FS().EmitArtifact("oidc-jwks-audit-report.md", "text/markdown; charset=utf-8", []byte(b.String()))
		if err != nil {
			return AuditOutput{}, err
		}
		out.Artifacts = append(out.Artifacts, art)
	}
	return out, nil
}

func main() {
	vraxter.Run(runAudit)
}
