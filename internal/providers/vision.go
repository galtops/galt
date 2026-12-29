package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Vision policy identifiers enforcing local PII containment and Turn-2 eviction.
const (
	VisionPolicyPIIContainment       = "pii_local_containment"
	VisionPolicyTextDistillLocally   = "text_in_pixels_distill_locally"
	VisionPolicyVisualTurn1ThenEvict = "visual_fidelity_turn1_then_evict"
)

// VisionDigestRequest models POST /v1/vision/digest on InsightForge.
type VisionDigestRequest struct {
	ImageDataURI string `json:"image"`
	Mode         string `json:"mode,omitempty"`
	Model        string `json:"model,omitempty"`
	Question     string `json:"question,omitempty"`
	RedactPII    bool   `json:"redact_pii,omitempty"`
}

// VisionRoutingPolicy captures server-reported and locally enforced image routing rules.
type VisionRoutingPolicy struct {
	Policy          string `json:"policy"`
	PassRawImage    bool   `json:"pass_raw_image"`
	EvictAfterTurn1 bool   `json:"evict_after_turn_1"`
	Reason          string `json:"reason,omitempty"`
}

// VisionTokenEconomics captures InsightForge's 30-turn ViT token savings calculation.
type VisionTokenEconomics struct {
	EstRawImageTokens     int `json:"est_raw_image_tokens"`
	DigestTokens          int `json:"digest_tokens"`
	Saved30TurnLoopTokens int `json:"saved_30_turn_loop_tokens"`
}

// VisionDigestResponse models the structured response from POST /v1/vision/digest.
type VisionDigestResponse struct {
	Model          string               `json:"model"`
	Mode           string               `json:"mode"`
	Category       string               `json:"category"`
	ContainsPII    bool                 `json:"contains_pii"`
	Summary        string               `json:"summary"`
	ContextBlock   string               `json:"context_block"`
	ExtractedText  string               `json:"extracted_text,omitempty"`
	Mermaid        string               `json:"mermaid,omitempty"`
	Routing        VisionRoutingPolicy  `json:"routing"`
	TokenEconomics VisionTokenEconomics `json:"token_economics"`
}

// VisionDigester abstracts local $0 vision triage for multi-turn agent loops.
type VisionDigester interface {
	DigestImage(ctx context.Context, req VisionDigestRequest) (VisionDigestResponse, error)
}

// DigestImage invokes POST /v1/vision/digest on an OpenAICompatClient (InsightForge)
// and enforces Galt's deterministic 3-rule PII & history-eviction policy.
func (c *OpenAICompatClient) DigestImage(ctx context.Context, req VisionDigestRequest) (VisionDigestResponse, error) {
	if !c.cfg.Enabled {
		return VisionDigestResponse{}, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	if strings.TrimSpace(req.ImageDataURI) == "" {
		return VisionDigestResponse{}, errors.New("vision_digest: image data URI or base64 is required")
	}
	if strings.TrimSpace(req.Mode) == "" {
		req.Mode = "auto"
	}

	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return VisionDigestResponse{}, fmt.Errorf("marshal vision_digest request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/vision/digest", bytes.NewReader(bodyBytes))
	if err != nil {
		return VisionDigestResponse{}, fmt.Errorf("build vision_digest request: %w", err)
	}
	c.applyHeaders(httpReq, req.Model, false, false)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return VisionDigestResponse{}, fmt.Errorf("post %s/vision/digest: %w", c.baseURL, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	if err != nil {
		return VisionDigestResponse{}, fmt.Errorf("read vision_digest response: %w", err)
	}
	if len(raw) > maxHTTPResponseBytes {
		return VisionDigestResponse{}, fmt.Errorf("vision_digest response exceeded %d bytes", maxHTTPResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return VisionDigestResponse{}, fmt.Errorf("vision_digest HTTP %d: %s", resp.StatusCode, trimExcerpt(string(raw), 400))
	}

	var parsed VisionDigestResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return VisionDigestResponse{}, fmt.Errorf("decode vision_digest json: %w", err)
	}
	parsed.Routing = EnforceVisionRoutingPolicy(parsed, req.RedactPII)
	return parsed, nil
}

// EnforceVisionRoutingPolicy deterministically applies the 3-rule local vision
// containment and history-eviction invariant regardless of caller overrides:
//  1. pii_local_containment: contains_pii || redact_pii -> pass_raw_image=false ALWAYS.
//  2. text_in_pixels_distill_locally: terminal_or_logs, dashboard_metrics,
//     document_or_form, or diagram_architecture with clean Mermaid -> pass_raw_image=false.
//  3. visual_fidelity_turn1_then_evict: ui_layout_or_visual, photo_or_artwork ->
//     pass_raw_image=true on Turn 1, evict_after_turn_1=true for Turns 2..K.
func EnforceVisionRoutingPolicy(resp VisionDigestResponse, redactPII bool) VisionRoutingPolicy {
	if resp.ContainsPII || redactPII {
		return VisionRoutingPolicy{
			Policy:          VisionPolicyPIIContainment,
			PassRawImage:    false,
			EvictAfterTurn1: false,
			Reason:          "PII detected or redaction requested; raw pixels contained locally",
		}
	}

	cat := strings.ToLower(strings.TrimSpace(resp.Category))
	switch cat {
	case "terminal_or_logs", "dashboard_metrics", "document_or_form":
		return VisionRoutingPolicy{
			Policy:          VisionPolicyTextDistillLocally,
			PassRawImage:    false,
			EvictAfterTurn1: false,
			Reason:          "text-heavy image distilled locally from Turn 1",
		}
	case "diagram_architecture":
		if strings.TrimSpace(resp.Mermaid) != "" {
			return VisionRoutingPolicy{
				Policy:          VisionPolicyTextDistillLocally,
				PassRawImage:    false,
				EvictAfterTurn1: false,
				Reason:          "architecture diagram distilled cleanly to Mermaid",
			}
		}
	}

	if resp.Routing.Policy == VisionPolicyTextDistillLocally && !resp.Routing.PassRawImage {
		return VisionRoutingPolicy{
			Policy:          VisionPolicyTextDistillLocally,
			PassRawImage:    false,
			EvictAfterTurn1: false,
			Reason:          resp.Routing.Reason,
		}
	}

	return VisionRoutingPolicy{
		Policy:          VisionPolicyVisualTurn1ThenEvict,
		PassRawImage:    true,
		EvictAfterTurn1: true,
		Reason:          "visual layout requires Turn 1 raw pixels, then evict to local digest on Turn 2+",
	}
}
