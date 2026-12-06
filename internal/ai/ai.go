package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/elangrr/aegis/internal/analyzer"
)

// Provider identifies a supported BYOK LLM backend.
type Provider string

const (
	ProviderOpenAI    Provider = "openai"
	ProviderAnthropic Provider = "anthropic"
	ProviderGemini    Provider = "gemini"
	ProviderOllama    Provider = "ollama"
)

const (
	defaultHTTPTimeout    = 45 * time.Second
	maxResponseBodyBytes  = 2 << 20 // 2 MiB
	maxErrorSnippetBytes  = 512
	anthropicAPIVersion   = "2023-06-01"
	anthropicMaxTokens    = 4096
	defaultModelOpenAI    = "gpt-4.1-mini"
	defaultModelAnthropic = "claude-sonnet-4-5"
	defaultModelGemini    = "gemini-2.5-flash"
	defaultModelOllama    = "qwen2.5-coder:7b"
	defaultBaseOpenAI     = "https://api.openai.com/v1"
	defaultBaseAnthropic  = "https://api.anthropic.com/v1"
	defaultBaseGemini     = "https://generativelanguage.googleapis.com/v1beta"
	defaultBaseOllama     = "http://127.0.0.1:11434"
)

// ReviewRequest carries opt-in BYOK credentials in memory only (never persisted).
type ReviewRequest struct {
	Provider       Provider           `json:"provider"`
	Model          string             `json:"model"`
	BaseURL        string             `json:"base_url,omitempty"`
	APIKey         string             `json:"-"` // never serialized to JSON
	Files          map[string]string  `json:"files"`
	StaticFindings []analyzer.Finding `json:"static_findings,omitempty"`
}

// Finding represents a business-logic or economic security finding from an AI model.
type Finding struct {
	Title           string `json:"title"`
	Severity        string `json:"severity"`
	File            string `json:"file"`
	Line            int    `json:"line,omitempty"`
	Explanation     string `json:"explanation"`
	ExploitScenario string `json:"exploit_scenario,omitempty"`
	Recommendation  string `json:"recommendation"`
}

// ReviewResponse holds AI deep-review findings kept separate from the deterministic static score.
type ReviewResponse struct {
	Provider Provider  `json:"provider"`
	Model    string    `json:"model"`
	Summary  string    `json:"summary"`
	Findings []Finding `json:"findings"`
}

// Review sends Gno source and existing static findings to the user's chosen BYOK LLM provider.
func Review(ctx context.Context, req ReviewRequest) (*ReviewResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	provider, model, baseURL, apiKey, err := validateAndResolve(req)
	if err != nil {
		return nil, err
	}

	systemPrompt := buildSystemPrompt()
	userPrompt := buildUserPrompt(req.Files, req.StaticFindings)

	endpoint, headers, payload, err := buildProviderRequest(provider, baseURL, model, apiKey, systemPrompt, userPrompt)
	if err != nil {
		return nil, sanitizeError(err, apiKey)
	}

	rawBody, err := doJSONRequest(ctx, endpoint, headers, payload, provider, apiKey)
	if err != nil {
		return nil, sanitizeError(err, apiKey)
	}

	contentText, err := extractProviderText(provider, rawBody)
	if err != nil {
		return nil, sanitizeError(err, apiKey)
	}

	parsed, err := parseReviewOutput(contentText)
	if err != nil {
		return nil, sanitizeError(err, apiKey)
	}

	return &ReviewResponse{
		Provider: provider,
		Model:    model,
		Summary:  parsed.Summary,
		Findings: parsed.Findings,
	}, nil
}

func validateAndResolve(req ReviewRequest) (Provider, string, string, string, error) {
	if len(req.Files) == 0 {
		return "", "", "", "", errors.New("ai review requires at least one file")
	}

	provider := Provider(strings.ToLower(strings.TrimSpace(string(req.Provider))))
	apiKey := strings.TrimSpace(req.APIKey)
	model := strings.TrimSpace(req.Model)
	baseURL := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")

	switch provider {
	case ProviderOpenAI:
		if apiKey == "" {
			return "", "", "", "", errors.New("API key is required for provider openai")
		}
		if model == "" {
			model = defaultModelOpenAI
		}
		if baseURL == "" {
			baseURL = defaultBaseOpenAI
		}
	case ProviderAnthropic:
		if apiKey == "" {
			return "", "", "", "", errors.New("API key is required for provider anthropic")
		}
		if model == "" {
			model = defaultModelAnthropic
		}
		if baseURL == "" {
			baseURL = defaultBaseAnthropic
		}
	case ProviderGemini:
		if apiKey == "" {
			return "", "", "", "", errors.New("API key is required for provider gemini")
		}
		if model == "" {
			model = defaultModelGemini
		}
		if baseURL == "" {
			baseURL = defaultBaseGemini
		}
	case ProviderOllama:
		if model == "" {
			model = defaultModelOllama
		}
		if baseURL == "" {
			baseURL = defaultBaseOllama
		}
	default:
		return "", "", "", "", fmt.Errorf("unsupported AI provider %q", req.Provider)
	}

	return provider, model, baseURL, apiKey, nil
}

func buildSystemPrompt() string {
	return strings.TrimSpace(`You are an expert Gno smart-contract security auditor.
Review the provided .gno source files for business-logic, economic, access-control, state-transition, and cross-function invariant vulnerabilities that static AST rules may miss.
Do not repeat issues that are already listed in the existing static findings.

Respond with a single strict JSON object and no other text, matching this schema:
{
  "summary": "Brief summary of the contract's business-logic security posture",
  "findings": [
    {
      "title": "Short descriptive title",
      "severity": "critical|high|medium|low|info",
      "file": "path/to/file.gno",
      "line": 1,
      "explanation": "Why this is a vulnerability",
      "exploit_scenario": "Concrete steps an attacker would take to exploit it",
      "recommendation": "Specific fix recommendation"
    }
  ]
}

If no additional vulnerabilities are found, return an empty "findings" array.`)
}

func buildUserPrompt(files map[string]string, staticFindings []analyzer.Finding) string {
	var b strings.Builder

	b.WriteString("Analyze the following Gno source files for business-logic, economic, access-control, state-transition, and cross-function invariant vulnerabilities.\n")

	if len(staticFindings) > 0 {
		b.WriteString("\nAlready-reported static findings (do not repeat these):\n")
		for _, f := range staticFindings {
			fmt.Fprintf(&b, "- [%s] %s (%s:%d): %s\n", f.Severity, f.RuleID, f.File, f.Line, f.Title)
		}
	}

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	b.WriteString("\nSource files:\n")
	for _, name := range names {
		fmt.Fprintf(&b, "\n=== FILE: %s ===\n", name)
		lines := strings.Split(files[name], "\n")
		for i, line := range lines {
			fmt.Fprintf(&b, "%d: %s\n", i+1, line)
		}
	}

	return b.String()
}

func buildProviderRequest(
	provider Provider,
	baseURL string,
	model string,
	apiKey string,
	systemPrompt string,
	userPrompt string,
) (string, map[string]string, []byte, error) {
	headers := map[string]string{
		"Content-Type": "application/json",
	}

	var (
		endpoint string
		bodyObj  any
	)

	switch provider {
	case ProviderOpenAI:
		endpoint = baseURL + "/chat/completions"
		headers["Authorization"] = "Bearer " + apiKey
		bodyObj = map[string]any{
			"model":       model,
			"temperature": 0.1,
			"response_format": map[string]string{
				"type": "json_object",
			},
			"messages": []map[string]string{
				{"role": "system", "content": systemPrompt},
				{"role": "user", "content": userPrompt},
			},
		}

	case ProviderAnthropic:
		endpoint = baseURL + "/messages"
		headers["x-api-key"] = apiKey
		headers["anthropic-version"] = anthropicAPIVersion
		bodyObj = map[string]any{
			"model":       model,
			"max_tokens":  anthropicMaxTokens,
			"temperature": 0.1,
			"system":      systemPrompt,
			"messages": []map[string]string{
				{"role": "user", "content": userPrompt},
			},
		}

	case ProviderGemini:
		endpoint = baseURL + "/models/" + url.PathEscape(model) + ":generateContent"
		headers["x-goog-api-key"] = apiKey
		bodyObj = map[string]any{
			"system_instruction": map[string]any{
				"parts": []map[string]string{
					{"text": systemPrompt},
				},
			},
			"contents": []map[string]any{
				{
					"role": "user",
					"parts": []map[string]string{
						{"text": userPrompt},
					},
				},
			},
			"generationConfig": map[string]any{
				"temperature":      0.1,
				"responseMimeType": "application/json",
			},
		}

	case ProviderOllama:
		endpoint = baseURL + "/api/chat"
		if apiKey != "" {
			headers["Authorization"] = "Bearer " + apiKey
		}
		bodyObj = map[string]any{
			"model":  model,
			"stream": false,
			"format": "json",
			"messages": []map[string]string{
				{"role": "system", "content": systemPrompt},
				{"role": "user", "content": userPrompt},
			},
		}

	default:
		return "", nil, nil, fmt.Errorf("unsupported AI provider %q", provider)
	}

	payload, err := json.Marshal(bodyObj)
	if err != nil {
		return "", nil, nil, fmt.Errorf("marshal %s request: %w", provider, err)
	}
	return endpoint, headers, payload, nil
}

func doJSONRequest(
	ctx context.Context,
	endpoint string,
	headers map[string]string,
	payload []byte,
	provider Provider,
	apiKey string,
) ([]byte, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("create %s HTTP request: %w", provider, err)
	}
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}

	client := &http.Client{Timeout: defaultHTTPTimeout}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("%s HTTP request failed: %w", provider, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s response body: %w", provider, err)
	}
	if len(body) > maxResponseBodyBytes {
		return nil, fmt.Errorf("%s response exceeded %d bytes", provider, maxResponseBodyBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := strings.TrimSpace(string(body))
		if len(snippet) > maxErrorSnippetBytes {
			snippet = snippet[:maxErrorSnippetBytes] + "..."
		}
		snippet = redactSecret(snippet, apiKey)
		if snippet == "" {
			return nil, fmt.Errorf("%s API returned HTTP %d", provider, resp.StatusCode)
		}
		return nil, fmt.Errorf("%s API returned HTTP %d: %s", provider, resp.StatusCode, snippet)
	}

	return body, nil
}

func extractProviderText(provider Provider, raw []byte) (string, error) {
	switch provider {
	case ProviderOpenAI:
		var resp struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return "", fmt.Errorf("decode openai response: %w", err)
		}
		if len(resp.Choices) == 0 || strings.TrimSpace(resp.Choices[0].Message.Content) == "" {
			return "", errors.New("openai response contained no content")
		}
		return resp.Choices[0].Message.Content, nil

	case ProviderAnthropic:
		var resp struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return "", fmt.Errorf("decode anthropic response: %w", err)
		}
		var parts []string
		for _, block := range resp.Content {
			if block.Type == "text" && strings.TrimSpace(block.Text) != "" {
				parts = append(parts, block.Text)
			}
		}
		if len(parts) == 0 {
			return "", errors.New("anthropic response contained no text content")
		}
		return strings.Join(parts, "\n"), nil

	case ProviderGemini:
		var resp struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return "", fmt.Errorf("decode gemini response: %w", err)
		}
		if len(resp.Candidates) == 0 {
			return "", errors.New("gemini response contained no candidates")
		}
		var parts []string
		for _, p := range resp.Candidates[0].Content.Parts {
			if strings.TrimSpace(p.Text) != "" {
				parts = append(parts, p.Text)
			}
		}
		if len(parts) == 0 {
			return "", errors.New("gemini response contained no text content")
		}
		return strings.Join(parts, "\n"), nil

	case ProviderOllama:
		var resp struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return "", fmt.Errorf("decode ollama response: %w", err)
		}
		if strings.TrimSpace(resp.Message.Content) == "" {
			return "", errors.New("ollama response contained no content")
		}
		return resp.Message.Content, nil

	default:
		return "", fmt.Errorf("unsupported AI provider %q", provider)
	}
}

type rawReviewPayload struct {
	Summary  string    `json:"summary"`
	Findings []Finding `json:"findings"`
}

func parseReviewOutput(text string) (*rawReviewPayload, error) {
	cleaned := stripMarkdownFences(text)
	jsonObj, ok := extractJSONObject(cleaned)
	if !ok {
		return nil, errors.New("model response did not contain a valid JSON object")
	}

	var payload rawReviewPayload
	if err := json.Unmarshal([]byte(jsonObj), &payload); err != nil {
		return nil, fmt.Errorf("parse model JSON output: %w", err)
	}

	payload.Summary = strings.TrimSpace(payload.Summary)
	if payload.Findings == nil {
		payload.Findings = []Finding{}
	}
	for i := range payload.Findings {
		f := &payload.Findings[i]
		f.Title = strings.TrimSpace(f.Title)
		f.Severity = normalizeSeverity(f.Severity)
		f.File = strings.TrimSpace(f.File)
		if f.Line < 0 {
			f.Line = 0
		}
		f.Explanation = strings.TrimSpace(f.Explanation)
		f.ExploitScenario = strings.TrimSpace(f.ExploitScenario)
		f.Recommendation = strings.TrimSpace(f.Recommendation)
	}

	return &payload, nil
}

func stripMarkdownFences(s string) string {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "```") {
		return trimmed
	}

	// Remove opening fence line (e.g., ```json or ```)
	if idx := strings.IndexByte(trimmed, '\n'); idx != -1 {
		trimmed = trimmed[idx+1:]
	} else {
		return ""
	}

	// Remove closing fence if present
	if idx := strings.LastIndex(trimmed, "```"); idx != -1 {
		trimmed = trimmed[:idx]
	}
	return strings.TrimSpace(trimmed)
}

func extractJSONObject(s string) (string, bool) {
	start := strings.IndexByte(s, '{')
	if start == -1 {
		return "", false
	}

	depth := 0
	inString := false
	escaped := false

	for i := start; i < len(s); i++ {
		ch := s[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inString = false
			}
			continue
		}

		switch ch {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1], true
			}
		}
	}

	return "", false
}

func normalizeSeverity(s string) string {
	if sev, ok := analyzer.ParseSeverity(s); ok {
		return string(sev)
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "moderate":
		return string(analyzer.SeverityMedium)
	case "informational":
		return string(analyzer.SeverityInfo)
	default:
		return string(analyzer.SeverityInfo)
	}
}

func sanitizeError(err error, secret string) error {
	if err == nil || secret == "" {
		return err
	}
	msg := redactSecret(err.Error(), secret)
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}

func redactSecret(s, secret string) string {
	if s == "" || secret == "" {
		return s
	}
	out := strings.ReplaceAll(s, secret, "[REDACTED]")
	if escaped := url.QueryEscape(secret); escaped != "" && escaped != secret {
		out = strings.ReplaceAll(out, escaped, "[REDACTED]")
	}
	return out
}
