// Command webhook-incident-dispatch is a controlled mutating Vraxter WASM skill
// demonstrating PlanGate WYSIWYS + HITL approval + SecretBroker zero-leak wire
// header injection for Slack, PagerDuty, Teams, or SIEM incident notifications.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	vraxter "github.com/vraxter/sdks/go"
)

const secretRefWebhookToken = "WEBHOOK_AUTH_TOKEN"

type DispatchInput struct {
	WebhookURL     string   `json:"webhook_url"`
	Severity       string   `json:"severity"`
	Title          string   `json:"title"`
	Summary        string   `json:"summary"`
	ControlIDs     []string `json:"control_ids,omitempty"`
	ArtifactSHA256 string   `json:"artifact_sha256,omitempty"`
	UseAuthSecret  bool     `json:"use_auth_secret,omitempty"`
	AuthHeaderName string   `json:"auth_header_name,omitempty"`
	AuthPrefix     string   `json:"auth_prefix,omitempty"`
}

func (in DispatchInput) Validate() error {
	u, err := url.Parse(strings.TrimSpace(in.WebhookURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return fmt.Errorf("%w: webhook_url must be a valid https:// URL", vraxter.ErrInvalidInput)
	}
	switch strings.ToUpper(strings.TrimSpace(in.Severity)) {
	case "INFO", "WARN", "HIGH", "CRITICAL":
	default:
		return fmt.Errorf("%w: severity must be INFO, WARN, HIGH, or CRITICAL", vraxter.ErrInvalidInput)
	}
	if err := vraxter.RequireNonEmpty("title", in.Title); err != nil {
		return err
	}
	if err := vraxter.RequireNonEmpty("summary", in.Summary); err != nil {
		return err
	}
	return nil
}

type DispatchOutput struct {
	Skill              string             `json:"skill"`
	Dispatched         bool               `json:"dispatched"`
	StatusCode         int                `json:"status_code"`
	WebhookURL         string             `json:"webhook_url"`
	PayloadSHA256      string             `json:"payload_sha256"`
	DispatchedAt       string             `json:"dispatched_at"`
	AuthSecretInjected bool               `json:"auth_secret_injected"`
	Artifacts          []vraxter.Artifact `json:"artifacts"`
}

func runDispatch(ctx vraxter.Context, in DispatchInput) (DispatchOutput, error) {
	now := ctx.Now().UTC().Format("2006-01-02T15:04:05Z")
	sev := strings.ToUpper(strings.TrimSpace(in.Severity))
	payloadObj := map[string]any{
		"source":          "vraxter-trust-kernel",
		"severity":        sev,
		"title":           strings.TrimSpace(in.Title),
		"summary":         strings.TrimSpace(in.Summary),
		"control_ids":     in.ControlIDs,
		"artifact_sha256": strings.TrimSpace(in.ArtifactSHA256),
		"timestamp":       now,
		// Slack/Teams compatible fallback text field
		"text": fmt.Sprintf("[%s] %s — %s", sev, strings.TrimSpace(in.Title), strings.TrimSpace(in.Summary)),
	}
	bodyBytes, err := json.Marshal(payloadObj)
	if err != nil {
		return DispatchOutput{}, err
	}
	sum := sha256.Sum256(bodyBytes)
	payloadHash := hex.EncodeToString(sum[:])

	httpReq := vraxter.HTTPRequest{
		Method: "POST",
		URL:    strings.TrimSpace(in.WebhookURL),
		Headers: map[string]string{
			"content-type": "application/json",
			"user-agent":   "vraxter-incident-dispatch/1.0",
		},
		Body: string(bodyBytes),
	}
	if in.UseAuthSecret {
		hdrName := strings.TrimSpace(in.AuthHeaderName)
		if hdrName == "" {
			hdrName = "authorization"
		}
		prefix := in.AuthPrefix
		if prefix == "" && strings.EqualFold(hdrName, "authorization") {
			prefix = "Bearer "
		}
		httpReq.SecretHeaders = map[string]vraxter.SecretHeaderInjection{
			strings.ToLower(hdrName): {Ref: secretRefWebhookToken, Prefix: prefix},
		}
	}

	resp, err := ctx.HTTP().Do(httpReq)
	if err != nil {
		return DispatchOutput{}, fmt.Errorf("%w: webhook delivery failed: %v", vraxter.ErrNetworkFailed, err)
	}

	out := DispatchOutput{
		Skill:              "webhook-incident-dispatch",
		Dispatched:         resp.StatusCode >= 200 && resp.StatusCode < 300,
		StatusCode:         resp.StatusCode,
		WebhookURL:         strings.TrimSpace(in.WebhookURL),
		PayloadSHA256:      payloadHash,
		DispatchedAt:       now,
		AuthSecretInjected: in.UseAuthSecret,
		Artifacts:          make([]vraxter.Artifact, 0, 1),
	}

	rawReceipt, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return DispatchOutput{}, err
	}
	art, err := ctx.FS().EmitArtifact("webhook-dispatch-receipt.json", "application/json", append(rawReceipt, '\n'))
	if err != nil {
		return DispatchOutput{}, err
	}
	out.Artifacts = append(out.Artifacts, art)
	return out, nil
}

func main() {
	vraxter.Run(runDispatch)
}
