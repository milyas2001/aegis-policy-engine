// Package ai provides Claude API integration for AI-assisted policy
// synthesis and optimization. Uses Anthropic's Claude to analyze
// behavioral profiles, suggest policy improvements, and explain
// security decisions.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	claudeAPIURL     = "https://api.anthropic.com/v1/messages"
	claudeModel      = "claude-sonnet-4-20250514"
	anthropicVersion = "2023-06-01"
	maxTokens        = 4096
)

// ClaudeClient wraps the Anthropic Claude API
type ClaudeClient struct {
	apiKey     string
	httpClient *http.Client
	model      string
}

// ClaudeRequest represents a request to the Claude API
type ClaudeRequest struct {
	Model     string          `json:"model"`
	MaxTokens int             `json:"max_tokens"`
	System    string          `json:"system,omitempty"`
	Messages  []ClaudeMessage `json:"messages"`
}

// ClaudeMessage represents a message in the conversation
type ClaudeMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ClaudeResponse represents a response from the Claude API
type ClaudeResponse struct {
	ID           string              `json:"id"`
	Type         string              `json:"type"`
	Role         string              `json:"role"`
	Content      []ClaudeContentBlock `json:"content"`
	Model        string              `json:"model"`
	StopReason   string              `json:"stop_reason"`
	StopSequence *string             `json:"stop_sequence"`
	Usage        ClaudeUsage         `json:"usage"`
}

// ClaudeContentBlock represents a content block in the response
type ClaudeContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ClaudeUsage represents token usage information
type ClaudeUsage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

// PolicySuggestion represents an AI-generated policy improvement
type PolicySuggestion struct {
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Before      string `json:"before,omitempty"`
	After       string `json:"after,omitempty"`
	Rationale   string `json:"rationale"`
}

// PolicyAnalysis contains the full AI analysis of a policy set
type PolicyAnalysis struct {
	OverallAssessment string             `json:"overall_assessment"`
	RiskLevel         string             `json:"risk_level"`
	Suggestions       []PolicySuggestion `json:"suggestions"`
	ComplianceNotes   []string           `json:"compliance_notes"`
	MitreCoverage     map[string]string  `json:"mitre_coverage"`
}

// NewClaudeClient creates a new Claude API client
func NewClaudeClient(apiKey string) *ClaudeClient {
	return &ClaudeClient{
		apiKey: apiKey,
		httpClient: &http.Client{
			Timeout: 120 * time.Second,
		},
		model: claudeModel,
	}
}

// sendRequest sends a request to the Claude API
func (c *ClaudeClient) sendRequest(ctx context.Context, req *ClaudeRequest) (*ClaudeResponse, error) {
	if c.apiKey == "" {
		return nil, fmt.Errorf("Claude API key not configured")
	}

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", claudeAPIURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-API-Key", c.apiKey)
	httpReq.Header.Set("anthropic-version", anthropicVersion)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("Claude API request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Claude API error (status %d): %s",
			resp.StatusCode, string(respBody))
	}

	var claudeResp ClaudeResponse
	if err := json.Unmarshal(respBody, &claudeResp); err != nil {
		return nil, fmt.Errorf("failed to parse Claude response: %w", err)
	}

	return &claudeResp, nil
}

// AnalyzePolicies sends generated policies to Claude for review and optimization
func (c *ClaudeClient) AnalyzePolicies(ctx context.Context, profileJSON string, policies map[string]string) (*PolicyAnalysis, error) {
	systemPrompt := `You are AEGIS, an expert Kubernetes security policy analyzer.
You analyze behavioral profiles and generated security policies (Tetragon, NetworkPolicy,
CiliumNetworkPolicy, seccomp, AppArmor) for Kubernetes workloads.

Your task is to:
1. Identify security gaps or over-permissive rules in the generated policies
2. Suggest specific improvements with before/after YAML/JSON snippets
3. Map observed behaviors to MITRE ATT&CK techniques
4. Check compliance with CIS Kubernetes benchmarks
5. Rate overall risk level

Respond ONLY with valid JSON matching this schema:
{
  "overall_assessment": "string",
  "risk_level": "low|medium|high|critical",
  "suggestions": [
    {
      "category": "string",
      "severity": "info|warning|error|critical",
      "description": "string",
      "before": "optional yaml/json snippet",
      "after": "improved yaml/json snippet",
      "rationale": "string"
    }
  ],
  "compliance_notes": ["string"],
  "mitre_coverage": {"technique_id": "coverage_status"}
}`

	var policySection strings.Builder
	policySection.WriteString("## Behavioral Profile\n```json\n")
	policySection.WriteString(profileJSON)
	policySection.WriteString("\n```\n\n")

	for name, content := range policies {
		policySection.WriteString(fmt.Sprintf("## %s\n```\n%s\n```\n\n", name, content))
	}

	req := &ClaudeRequest{
		Model:     c.model,
		MaxTokens: maxTokens,
		System:    systemPrompt,
		Messages: []ClaudeMessage{
			{
				Role:    "user",
				Content: fmt.Sprintf("Analyze these AEGIS-generated security policies and suggest improvements:\n\n%s", policySection.String()),
			},
		},
	}

	resp, err := c.sendRequest(ctx, req)
	if err != nil {
		return nil, err
	}

	// Extract text from response
	var responseText string
	for _, block := range resp.Content {
		if block.Type == "text" {
			responseText += block.Text
		}
	}

	// Parse the JSON response
	var analysis PolicyAnalysis
	if err := json.Unmarshal([]byte(responseText), &analysis); err != nil {
		// If JSON parsing fails, create a basic analysis from the text
		analysis = PolicyAnalysis{
			OverallAssessment: responseText,
			RiskLevel:         "unknown",
		}
	}

	return &analysis, nil
}

// OptimizeSeccompProfile asks Claude to optimize a seccomp profile
func (c *ClaudeClient) OptimizeSeccompProfile(ctx context.Context, profile string, workloadType string) (string, error) {
	systemPrompt := `You are an expert in Linux seccomp profiles for container security.
Given a seccomp profile JSON, optimize it by:
1. Removing unnecessary syscalls
2. Adding missing syscalls that the workload type typically needs
3. Adding argument-level filtering for dangerous syscalls
4. Ensuring the profile won't break the application

Return ONLY the optimized seccomp profile JSON, no other text.`

	req := &ClaudeRequest{
		Model:     c.model,
		MaxTokens: maxTokens,
		System:    systemPrompt,
		Messages: []ClaudeMessage{
			{
				Role: "user",
				Content: fmt.Sprintf("Optimize this seccomp profile for a '%s' workload:\n\n```json\n%s\n```",
					workloadType, profile),
			},
		},
	}

	resp, err := c.sendRequest(ctx, req)
	if err != nil {
		return "", err
	}

	for _, block := range resp.Content {
		if block.Type == "text" {
			// Strip markdown code fences if present
			text := block.Text
			text = strings.TrimPrefix(text, "```json\n")
			text = strings.TrimPrefix(text, "```\n")
			text = strings.TrimSuffix(text, "\n```")
			return text, nil
		}
	}

	return "", fmt.Errorf("no text in Claude response")
}

// ExplainPolicy asks Claude to generate a human-readable explanation of a policy
func (c *ClaudeClient) ExplainPolicy(ctx context.Context, policyYAML string, policyType string) (string, error) {
	systemPrompt := `You are a Kubernetes security expert. Explain the given security policy
in plain English that a DevOps engineer can understand. Cover:
1. What the policy does
2. What it allows and blocks
3. Potential impact on the application
4. Why each rule exists

Be concise but thorough.`

	req := &ClaudeRequest{
		Model:     c.model,
		MaxTokens: maxTokens,
		System:    systemPrompt,
		Messages: []ClaudeMessage{
			{
				Role: "user",
				Content: fmt.Sprintf("Explain this %s policy:\n\n```yaml\n%s\n```",
					policyType, policyYAML),
			},
		},
	}

	resp, err := c.sendRequest(ctx, req)
	if err != nil {
		return "", err
	}

	for _, block := range resp.Content {
		if block.Type == "text" {
			return block.Text, nil
		}
	}

	return "", fmt.Errorf("no text in Claude response")
}

// SuggestRemediations asks Claude for remediation steps given a drift detection
func (c *ClaudeClient) SuggestRemediations(ctx context.Context, driftReport string) ([]PolicySuggestion, error) {
	systemPrompt := `You are AEGIS, a Kubernetes security system. A behavioral drift has been detected
(new behaviors not matching the established profile). Suggest specific remediation actions.

Respond ONLY with a JSON array of suggestions:
[
  {
    "category": "string",
    "severity": "info|warning|error|critical",
    "description": "string",
    "rationale": "string"
  }
]`

	req := &ClaudeRequest{
		Model:     c.model,
		MaxTokens: maxTokens,
		System:    systemPrompt,
		Messages: []ClaudeMessage{
			{
				Role:    "user",
				Content: fmt.Sprintf("Drift detected:\n\n%s\n\nSuggest remediations.", driftReport),
			},
		},
	}

	resp, err := c.sendRequest(ctx, req)
	if err != nil {
		return nil, err
	}

	for _, block := range resp.Content {
		if block.Type == "text" {
			var suggestions []PolicySuggestion
			if err := json.Unmarshal([]byte(block.Text), &suggestions); err != nil {
				return nil, fmt.Errorf("failed to parse suggestions: %w", err)
			}
			return suggestions, nil
		}
	}

	return nil, fmt.Errorf("no response from Claude")
}
