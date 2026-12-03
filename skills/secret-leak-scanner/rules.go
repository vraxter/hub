package main

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"regexp"
	"strings"
)

type detectorRule struct {
	controlID   string
	name        string
	severity    string
	re          *regexp.Regexp
	remediation string
}

var (
	staticRules = []detectorRule{
		{
			controlID:   "SEC-AWS-001",
			name:        "AWS Access Key ID",
			severity:    "FAIL",
			re:          regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
			remediation: "Revoke and rotate the AWS IAM access key immediately; inject credentials via Vraxter SecretStore or IAM workload identity.",
		},
		{
			controlID:   "SEC-GCP-001",
			name:        "Google Cloud API Key",
			severity:    "FAIL",
			re:          regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`),
			remediation: "Revoke the GCP API key, restrict API/referrer scopes, and move secrets into encrypted vault storage.",
		},
		{
			controlID:   "SEC-GH-001",
			name:        "GitHub Personal or OAuth Token",
			severity:    "FAIL",
			re:          regexp.MustCompile(`\b(?:ghp_[0-9A-Za-z]{36}|gho_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,82})\b`),
			remediation: "Revoke the GitHub token immediately and switch to short-lived GitHub App installation tokens.",
		},
		{
			controlID:   "SEC-GL-001",
			name:        "GitLab Personal Access Token",
			severity:    "FAIL",
			re:          regexp.MustCompile(`\bglpat-[0-9A-Za-z\-_]{20,64}\b`),
			remediation: "Revoke the GitLab PAT and audit recent repository/API access logs.",
		},
		{
			controlID:   "SEC-STRIPE-001",
			name:        "Stripe Live Secret Key",
			severity:    "FAIL",
			re:          regexp.MustCompile(`\b(?:sk_live|rk_live)_[0-9A-Za-z]{20,99}\b`),
			remediation: "Roll the Stripe live API key in the Stripe dashboard and review recent payment API charges.",
		},
		{
			controlID:   "SEC-SLACK-001",
			name:        "Slack API Token",
			severity:    "FAIL",
			re:          regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z\-]{10,64}\b`),
			remediation: "Revoke the Slack workspace token and rotate OAuth app credentials.",
		},
		{
			controlID:   "SEC-PEM-001",
			name:        "Private Key PEM Material",
			severity:    "FAIL",
			re:          regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
			remediation: "Remove raw private key material from configs/repos, reissue certificates/keys, and store keys with 0600 OS ACLs.",
		},
		{
			controlID:   "SEC-DB-001",
			name:        "Database Connection URI With Embedded Password",
			severity:    "FAIL",
			re:          regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]{6,}@[^\s"']+`),
			remediation: "Rotate the database credential and supply passwords via encrypted SecretStore references rather than inline URIs.",
		},
		{
			controlID:   "SEC-JWT-001",
			name:        "JSON Web Token (JWT)",
			severity:    "WARN",
			re:          regexp.MustCompile(`\beyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b`),
			remediation: "Ensure bearer tokens are never persisted in configs or logs; invalidate active sessions if token is live.",
		},
	}

	genericAssignRe = regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\s*[:=]\s*["']?([A-Za-z0-9+/=_\-\.]{16,128})["']?`)
)

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return math.Round(ent*100) / 100
}

// redactSecret guarantees the raw credential NEVER appears in stdout, reports, or AuditLedger.
func redactSecret(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) <= 8 {
		return "****"
	}
	if strings.HasPrefix(s, "-----BEGIN ") {
		return s[:16] + "...[REDACTED_PEM]"
	}
	return s[:4] + "****" + s[len(s)-4:]
}

func secretHashPrefix(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:4])
}

func isPlaceholderOrAllowed(val string, allowlist []string) bool {
	lower := strings.ToLower(strings.TrimSpace(val))
	for _, marker := range []string{"example", "changeme", "placeholder", "your_", "dummy", "redacted", "xxxx", "<secret>", "${"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	for _, pat := range allowlist {
		if pat != "" && strings.Contains(val, pat) {
			return true
		}
	}
	return false
}
