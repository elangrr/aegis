package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/elangrr/aegis/internal/analyzer"
)

func sampleFiles() map[string]string {
	return map[string]string{
		"vault.gno": `package vault

import "std"

var balances = make(map[std.Address]int64)

func Withdraw(amount int64) {
	caller := std.PreviousRealm().Address()
	balances[caller] -= amount
}`,
	}
}

func sampleStaticFindings() []analyzer.Finding {
	return []analyzer.Finding{
		{
			RuleID:   "AEGIS-001",
			Title:    "Unchecked subtraction",
			Severity: analyzer.SeverityMedium,
			File:     "vault.gno",
			Line:     9,
		},
	}
}

func TestReviewOpenAI(t *testing.T) {
	const testKey = "sk-test-openai-secret-123"

	var gotPath, gotAuth string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode request: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{
					"message": map[string]any{
						"content": `{"summary":"Found balance underflow risk.","findings":[{"title":"Missing balance check before withdrawal","severity":"HIGH","file":"vault.gno","line":9,"explanation":"Balances can go negative.","exploit_scenario":"Call Withdraw with arbitrary amount.","recommendation":"Verify balances[caller] >= amount."}]}`,
					},
				},
			},
		})
	}))
	defer srv.Close()

	resp, err := Review(context.Background(), ReviewRequest{
		Provider:       ProviderOpenAI,
		BaseURL:        srv.URL,
		APIKey:         testKey,
		Files:          sampleFiles(),
		StaticFindings: sampleStaticFindings(),
	})
	if err != nil {
		t.Fatalf("Review() error = %v", err)
	}

	if gotPath != "/chat/completions" {
		t.Errorf("path = %q, want /chat/completions", gotPath)
	}
	if gotAuth != "Bearer "+testKey {
		t.Errorf("Authorization = %q, want Bearer <key>", gotAuth)
	}
	if gotBody["model"] != defaultModelOpenAI {
		t.Errorf("request model = %v, want %q", gotBody["model"], defaultModelOpenAI)
	}
	msgs, ok := gotBody["messages"].([]any)
	if !ok || len(msgs) != 2 {
		t.Fatalf("messages = %#v, want 2 messages", gotBody["messages"])
	}
	userMsg := msgs[1].(map[string]any)["content"].(string)
	if !strings.Contains(userMsg, "vault.gno") || !strings.Contains(userMsg, "AEGIS-001") {
		t.Errorf("user prompt missing file or static finding context")
	}

	if resp.Provider != ProviderOpenAI || resp.Model != defaultModelOpenAI {
		t.Errorf("resp provider/model = %q/%q", resp.Provider, resp.Model)
	}
	if resp.Summary != "Found balance underflow risk." {
		t.Errorf("summary = %q", resp.Summary)
	}
	if len(resp.Findings) != 1 {
		t.Fatalf("len(findings) = %d, want 1", len(resp.Findings))
	}
	if resp.Findings[0].Severity != "high" {
		t.Errorf("severity = %q, want high", resp.Findings[0].Severity)
	}
	if resp.Findings[0].Line != 9 {
		t.Errorf("line = %d, want 9", resp.Findings[0].Line)
	}
}

func TestReviewAnthropic(t *testing.T) {
	const testKey = "test-anthropic-key-456"

	var gotPath, gotKey, gotVersion string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = r.Header.Get("x-api-key")
		gotVersion = r.Header.Get("anthropic-version")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode request: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"content": []map[string]any{
				{
					"type": "text",
					"text": `{"summary":"Access control review complete.","findings":[{"title":"Zero-amount withdrawal allowed","severity":"low","file":"vault.gno","line":7,"explanation":"Negative or zero amounts are not rejected.","exploit_scenario":"Pass negative amount to inflate balance.","recommendation":"Require amount > 0."}]}`,
				},
			},
		})
	}))
	defer srv.Close()

	resp, err := Review(context.Background(), ReviewRequest{
		Provider: ProviderAnthropic,
		BaseURL:  srv.URL,
		APIKey:   testKey,
		Files:    sampleFiles(),
	})
	if err != nil {
		t.Fatalf("Review() error = %v", err)
	}

	if gotPath != "/messages" {
		t.Errorf("path = %q, want /messages", gotPath)
	}
	if gotKey != testKey {
		t.Errorf("x-api-key = %q, want %q", gotKey, testKey)
	}
	if gotVersion != anthropicAPIVersion {
		t.Errorf("anthropic-version = %q, want %q", gotVersion, anthropicAPIVersion)
	}
	if gotBody["model"] != defaultModelAnthropic {
		t.Errorf("request model = %v, want %q", gotBody["model"], defaultModelAnthropic)
	}
	if _, ok := gotBody["system"].(string); !ok {
		t.Errorf("missing system prompt in anthropic request")
	}
	if len(resp.Findings) != 1 || resp.Findings[0].Severity != "low" {
		t.Errorf("unexpected findings: %+v", resp.Findings)
	}
}

func TestReviewGemini(t *testing.T) {
	const testKey = "test-gemini-key-789"

	var gotPath, gotQuery, gotKey string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotKey = r.Header.Get("x-goog-api-key")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode request: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{
				{
					"content": map[string]any{
						"parts": []map[string]any{
							{
								"text": `{"summary":"Critical accounting bug.","findings":[{"title":"Negative withdrawal mints balance","severity":"critical","file":"vault.gno","line":9,"explanation":"Subtracting a negative amount increases balance.","exploit_scenario":"Call Withdraw(-1000000).","recommendation":"Validate amount > 0."}]}`,
							},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	resp, err := Review(context.Background(), ReviewRequest{
		Provider: ProviderGemini,
		BaseURL:  srv.URL,
		APIKey:   testKey,
		Files:    sampleFiles(),
	})
	if err != nil {
		t.Fatalf("Review() error = %v", err)
	}

	wantPath := "/models/" + defaultModelGemini + ":generateContent"
	if gotPath != wantPath {
		t.Errorf("path = %q, want %q", gotPath, wantPath)
	}
	if gotQuery != "" || strings.Contains(gotPath, testKey) {
		t.Errorf("API key must not be in URL or query string: path=%q query=%q", gotPath, gotQuery)
	}
	if gotKey != testKey {
		t.Errorf("x-goog-api-key = %q, want %q", gotKey, testKey)
	}
	if _, ok := gotBody["system_instruction"]; !ok {
		t.Errorf("missing system_instruction in gemini request")
	}
	if resp.Model != defaultModelGemini {
		t.Errorf("model = %q, want %q", resp.Model, defaultModelGemini)
	}
	if len(resp.Findings) != 1 || resp.Findings[0].Severity != "critical" {
		t.Errorf("unexpected findings: %+v", resp.Findings)
	}
}

func TestReviewOllamaNoAPIKey(t *testing.T) {
	var gotPath, gotAuth string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode request: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]any{
				"content": `{"summary":"No additional issues found.","findings":[]}`,
			},
		})
	}))
	defer srv.Close()

	resp, err := Review(context.Background(), ReviewRequest{
		Provider: ProviderOllama,
		BaseURL:  srv.URL,
		Files:    sampleFiles(),
	})
	if err != nil {
		t.Fatalf("Review() error = %v", err)
	}

	if gotPath != "/api/chat" {
		t.Errorf("path = %q, want /api/chat", gotPath)
	}
	if gotAuth != "" {
		t.Errorf("Authorization header should be empty for keyless ollama, got %q", gotAuth)
	}
	if gotBody["model"] != defaultModelOllama {
		t.Errorf("model = %v, want %q", gotBody["model"], defaultModelOllama)
	}
	if gotBody["stream"] != false {
		t.Errorf("stream = %v, want false", gotBody["stream"])
	}
	if resp.Provider != ProviderOllama || len(resp.Findings) != 0 {
		t.Errorf("unexpected resp: %+v", resp)
	}
}

func TestParseReviewOutputMarkdownFencedAndNormalization(t *testing.T) {
	raw := "Here is the audit result:\n```json\n" + `{
  "summary": "  Detected invariant violation.  ",
  "findings": [
    {
      "title": "State desync {balances}",
      "severity": "Moderate",
      "file": "vault.gno",
      "line": -5,
      "explanation": "Map entry {caller: amount} is mutated without check.",
      "exploit_scenario": "Invoke Withdraw repeatedly.",
      "recommendation": "Check balance first."
    },
    {
      "title": "Unknown severity fallback",
      "severity": "weird-level",
      "file": "vault.gno",
      "line": 12,
      "explanation": "Minor note.",
      "recommendation": "Document invariant."
    }
  ]
}` + "\n```\nDone."

	parsed, err := parseReviewOutput(raw)
	if err != nil {
		t.Fatalf("parseReviewOutput() error = %v", err)
	}
	if parsed.Summary != "Detected invariant violation." {
		t.Errorf("summary = %q", parsed.Summary)
	}
	if len(parsed.Findings) != 2 {
		t.Fatalf("len(findings) = %d, want 2", len(parsed.Findings))
	}
	if parsed.Findings[0].Severity != "medium" {
		t.Errorf("finding[0].Severity = %q, want medium", parsed.Findings[0].Severity)
	}
	if parsed.Findings[0].Line != 0 {
		t.Errorf("finding[0].Line = %d, want 0 (clamped)", parsed.Findings[0].Line)
	}
	if parsed.Findings[1].Severity != "info" {
		t.Errorf("finding[1].Severity = %q, want info", parsed.Findings[1].Severity)
	}
}

func TestValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		req  ReviewRequest
	}{
		{
			name: "empty files",
			req: ReviewRequest{
				Provider: ProviderOpenAI,
				APIKey:   "sk-123",
			},
		},
		{
			name: "invalid provider",
			req: ReviewRequest{
				Provider: Provider("unknown"),
				APIKey:   "sk-123",
				Files:    sampleFiles(),
			},
		},
		{
			name: "missing openai api key",
			req: ReviewRequest{
				Provider: ProviderOpenAI,
				Files:    sampleFiles(),
			},
		},
		{
			name: "missing anthropic api key",
			req: ReviewRequest{
				Provider: ProviderAnthropic,
				Files:    sampleFiles(),
			},
		},
		{
			name: "missing gemini api key",
			req: ReviewRequest{
				Provider: ProviderGemini,
				Files:    sampleFiles(),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Review(context.Background(), tc.req)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestAPIKeyNeverLeakedInErrors(t *testing.T) {
	const secretKey = "sk-super-secret-do-not-leak-999"

	statuses := []int{http.StatusUnauthorized, http.StatusInternalServerError}
	for _, code := range statuses {
		t.Run(http.StatusText(code), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(code)
				_, _ = w.Write([]byte(`{"error":"invalid credentials for key ` + secretKey + `"}`))
			}))
			defer srv.Close()

			_, err := Review(context.Background(), ReviewRequest{
				Provider: ProviderOpenAI,
				BaseURL:  srv.URL,
				APIKey:   secretKey,
				Files:    sampleFiles(),
			})
			if err == nil {
				t.Fatalf("expected error for HTTP %d, got nil", code)
			}
			if strings.Contains(err.Error(), secretKey) {
				t.Fatalf("error leaked API key: %v", err)
			}
			if !strings.Contains(err.Error(), "[REDACTED]") {
				t.Errorf("expected redacted placeholder in error: %v", err)
			}
		})
	}
}

func TestReviewRequestJSONOmitsAPIKey(t *testing.T) {
	const secretKey = "sk-never-serialize-me"
	data, err := json.Marshal(ReviewRequest{
		Provider: ProviderOpenAI,
		Model:    "gpt-4.1-mini",
		APIKey:   secretKey,
		Files:    sampleFiles(),
	})
	if err != nil {
		t.Fatalf("marshal error = %v", err)
	}
	if strings.Contains(string(data), secretKey) {
		t.Fatalf("ReviewRequest JSON serialized APIKey: %s", string(data))
	}
}

func TestResponseBodySizeLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		oversized := strings.Repeat("a", maxResponseBodyBytes+10)
		_, _ = w.Write([]byte(oversized))
	}))
	defer srv.Close()

	_, err := Review(context.Background(), ReviewRequest{
		Provider: ProviderOllama,
		BaseURL:  srv.URL,
		Files:    sampleFiles(),
	})
	if err == nil {
		t.Fatal("expected error for oversized response body, got nil")
	}
	if !strings.Contains(err.Error(), "exceeded") {
		t.Errorf("unexpected error: %v", err)
	}
}
