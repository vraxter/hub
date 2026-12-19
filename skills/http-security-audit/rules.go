package main

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	vraxter "github.com/vraxter/sdks/go"
)

var (
	hstsMaxAgeRe   = regexp.MustCompile(`(?i)max-age\s*=\s*(\d+)`)
	serverVerRe    = regexp.MustCompile(`/\d+\.\d+`)
	sensitivePaths = []string{"/.env", "/.git/HEAD", "/metrics", "/actuator/env", "/swagger.json"}
)

func evaluateHTTPTarget(ctx vraxter.Context, tgt TargetInput) TargetResult {
	res := TargetResult{
		URL:      strings.TrimSpace(tgt.URL),
		Severity: "PASS",
		Findings: make([]HTTPFinding, 0),
	}
	add := func(f HTTPFinding) {
		res.Findings = append(res.Findings, f)
		if f.Severity == "FAIL" {
			res.Severity = "FAIL"
		} else if res.Severity == "PASS" {
			res.Severity = "WARN"
		}
	}

	probeOrigin := "https://untrusted-audit-origin.invalid"
	hdrReq := map[string]string{
		"origin":     probeOrigin,
		"user-agent": "vraxter-http-security-audit/1.0",
	}
	// Prefer HEAD so large HTML homepages (>256KB) do not exceed response byte caps;
	// fall back to GET when the target rejects HEAD (405/501) or returns a probe error.
	resp, err := ctx.HTTP().Do(vraxter.HTTPRequest{
		Method:  "HEAD",
		URL:     res.URL,
		Headers: hdrReq,
	})
	if err != nil || resp.StatusCode == 405 || resp.StatusCode == 501 {
		resp, err = ctx.HTTP().Do(vraxter.HTTPRequest{
			Method:  "GET",
			URL:     res.URL,
			Headers: hdrReq,
		})
	}
	if err != nil {
		add(HTTPFinding{
			ControlID: "HTTP-000", Severity: "FAIL",
			Message:     "HTTP request failed: " + err.Error(),
			Remediation: "Verify target reachability, DNS resolution, and NetShield domain/port allowlist.",
		})
		return res
	}
	res.StatusCode = resp.StatusCode
	hdrs := lowerHeaders(resp.Headers)

	isHTTPS := strings.HasPrefix(strings.ToLower(res.URL), "https://")
	reqHSTS := tgt.RequireHSTS == nil || *tgt.RequireHSTS
	reqCSP := tgt.RequireCSP != nil && *tgt.RequireCSP

	// HTTP-001: HSTS
	if isHTTPS {
		hsts := hdrs["strict-transport-security"]
		if hsts == "" {
			sev := "WARN"
			if reqHSTS {
				sev = "FAIL"
			}
			add(HTTPFinding{
				ControlID: "HTTP-001", Severity: sev,
				Message:     "Missing Strict-Transport-Security (HSTS) header on HTTPS endpoint",
				Remediation: "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
			})
		} else if m := hstsMaxAgeRe.FindStringSubmatch(hsts); len(m) < 2 || atoiSafe(m[1]) < 31536000 {
			add(HTTPFinding{
				ControlID: "HTTP-001", Severity: "WARN",
				Message:     fmt.Sprintf("HSTS max-age is below 1 year (31536000s): %q", hsts),
				Remediation: "Increase HSTS max-age to at least 31536000 seconds.",
			})
		}
	} else {
		add(HTTPFinding{
			ControlID: "HTTP-001", Severity: "FAIL",
			Message:     "Endpoint audited over plaintext HTTP instead of HTTPS",
			Remediation: "Enforce TLS 1.3 HTTPS and redirect/disable plaintext HTTP listeners.",
		})
	}

	// HTTP-002: Content-Security-Policy
	csp := hdrs["content-security-policy"]
	if csp == "" {
		sev := "WARN"
		if reqCSP {
			sev = "FAIL"
		}
		add(HTTPFinding{
			ControlID: "HTTP-002", Severity: sev,
			Message:     "Missing Content-Security-Policy (CSP) header",
			Remediation: "Define a strict Content-Security-Policy without unsafe-inline or unsafe-eval.",
		})
	} else if strings.Contains(strings.ToLower(csp), "unsafe-eval") {
		add(HTTPFinding{
			ControlID: "HTTP-002", Severity: "WARN",
			Message:     "Content-Security-Policy permits 'unsafe-eval'",
			Remediation: "Remove 'unsafe-eval' from CSP directives.",
		})
	}

	// HTTP-003: Baseline hardening headers
	if !strings.EqualFold(strings.TrimSpace(hdrs["x-content-type-options"]), "nosniff") {
		add(HTTPFinding{
			ControlID: "HTTP-003", Severity: "WARN",
			Message:     "Missing or invalid X-Content-Type-Options: nosniff header",
			Remediation: "Emit X-Content-Type-Options: nosniff on all HTTP responses.",
		})
	}
	if hdrs["x-frame-options"] == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		add(HTTPFinding{
			ControlID: "HTTP-003", Severity: "WARN",
			Message:     "Missing clickjacking defense (neither X-Frame-Options nor CSP frame-ancestors)",
			Remediation: "Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
		})
	}

	// HTTP-004: CORS misconfiguration
	acao := strings.TrimSpace(hdrs["access-control-allow-origin"])
	acac := strings.EqualFold(strings.TrimSpace(hdrs["access-control-allow-credentials"]), "true")
	if acao == "*" && acac {
		add(HTTPFinding{
			ControlID: "HTTP-004", Severity: "FAIL",
			Message:     "CORS allows wildcard origin '*' combined with Access-Control-Allow-Credentials: true",
			Remediation: "Restrict Access-Control-Allow-Origin to an explicit corporate allowlist.",
		})
	} else if strings.EqualFold(acao, probeOrigin) {
		sev := "WARN"
		if acac {
			sev = "FAIL"
		}
		add(HTTPFinding{
			ControlID: "HTTP-004", Severity: sev,
			Message:     "CORS blindly reflects untrusted Origin header",
			Remediation: "Validate Origin against a strict static allowlist before setting CORS headers.",
		})
	}

	// HTTP-005: Cookie attributes
	if cookie := hdrs["set-cookie"]; cookie != "" {
		low := strings.ToLower(cookie)
		if isHTTPS && !strings.Contains(low, "secure") {
			add(HTTPFinding{
				ControlID: "HTTP-005", Severity: "FAIL",
				Message:     "Set-Cookie header on HTTPS response is missing the 'Secure' attribute",
				Remediation: "Add Secure, HttpOnly, and SameSite=Strict/Lax to all session cookies.",
			})
		}
		if !strings.Contains(low, "httponly") {
			add(HTTPFinding{
				ControlID: "HTTP-005", Severity: "WARN",
				Message:     "Set-Cookie header is missing the 'HttpOnly' attribute",
				Remediation: "Mark session cookies HttpOnly to block JavaScript theft via XSS.",
			})
		}
	}

	// HTTP-006: Server banner leakage
	if srv := hdrs["server"]; serverVerRe.MatchString(srv) {
		add(HTTPFinding{
			ControlID: "HTTP-006", Severity: "WARN",
			Message:     fmt.Sprintf("Server header leaks software version: %q", srv),
			Remediation: "Strip version numbers from Server and X-Powered-By headers at the reverse proxy.",
		})
	}
	if xpb := hdrs["x-powered-by"]; xpb != "" {
		add(HTTPFinding{
			ControlID: "HTTP-006", Severity: "WARN",
			Message:     fmt.Sprintf("X-Powered-By header exposes backend stack: %q", xpb),
			Remediation: "Remove X-Powered-By response header.",
		})
	}

	// HTTP-007: Opt-in sensitive path checks
	if tgt.CheckSensitivePaths {
		if base, err := url.Parse(res.URL); err == nil {
			origin := base.Scheme + "://" + base.Host
			for _, p := range sensitivePaths {
				pResp, pErr := ctx.HTTP().Do(vraxter.HTTPRequest{Method: "GET", URL: origin + p})
				if pErr == nil && pResp.StatusCode == 200 && len(strings.TrimSpace(pResp.Body)) > 0 {
					add(HTTPFinding{
						ControlID: "HTTP-007", Severity: "FAIL",
						Message:     fmt.Sprintf("Sensitive path %s returned HTTP 200 (%d bytes)", p, len(pResp.Body)),
						Remediation: fmt.Sprintf("Block external/unauthenticated access to %s at ingress or disable the debug endpoint.", p),
					})
				}
			}
		}
	}
	return res
}

func lowerHeaders(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return out
}

func atoiSafe(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
