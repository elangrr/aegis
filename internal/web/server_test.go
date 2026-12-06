package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"go/ast"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/elangrr/aegis/internal/analyzer"
	"github.com/elangrr/aegis/internal/config"
	"github.com/elangrr/aegis/internal/fetcher"
)

type stubRule struct {
	meta analyzer.RuleMetadata
}

func (r stubRule) Meta() analyzer.RuleMetadata { return r.meta }

func (r stubRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	var out []analyzer.Finding
	ast.Inspect(ctx.AST, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if ok && fn.Name != nil && fn.Name.Name == "Unsafe" {
			out = append(out, ctx.NewFinding(r.meta, fn, "found Unsafe function"))
		}
		return true
	})
	return out
}

func newTestEngine() *analyzer.Engine {
	return analyzer.NewEngine([]analyzer.Rule{
		stubRule{
			meta: analyzer.RuleMetadata{
				ID:          "AEG901",
				Title:       "Avoid Unsafe helper",
				Category:    "security",
				Severity:    analyzer.SeverityHigh,
				Description: "Test rule that flags functions named Unsafe.",
				Suggestion:  "Rename or guard Unsafe.",
			},
		},
		stubRule{
			meta: analyzer.RuleMetadata{
				ID:          "AEG900",
				Title:       "Info notice",
				Category:    "style",
				Severity:    analyzer.SeverityInfo,
				Description: "Low priority info rule.",
				Suggestion:  "No action required.",
			},
		},
	})
}

func TestHandleIndex(t *testing.T) {
	h := NewHandler(newTestEngine(), config.Default())

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{"aegis", "Load Vulnerable Example", "Audit Live Realm", "Download JSON"} {
		if !strings.Contains(body, want) {
			t.Errorf("index.html missing expected text %q", want)
		}
	}

	// Unknown path should 404.
	req404 := httptest.NewRequest(http.MethodGet, "/does-not-exist", nil)
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("GET /does-not-exist status = %d, want 404", rec404.Code)
	}
}

func TestHandleRules(t *testing.T) {
	h := NewHandler(newTestEngine(), config.Default())

	req := httptest.NewRequest(http.MethodGet, "/api/rules", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/rules status = %d, want 200", rec.Code)
	}

	var rules []analyzer.RuleMetadata
	if err := json.Unmarshal(rec.Body.Bytes(), &rules); err != nil {
		t.Fatalf("decode rules json: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("len(rules) = %d, want 2", len(rules))
	}
	if rules[0].ID != "AEG900" || rules[1].ID != "AEG901" {
		t.Fatalf("rules not sorted by ID: got %v, %v", rules[0].ID, rules[1].ID)
	}
}

func TestHandleScanSource(t *testing.T) {
	h := NewHandler(newTestEngine(), config.Default())

	payload := map[string]any{
		"filename":     "vault.gno",
		"source":       "package vault\n\nfunc Unsafe() {}\n",
		"min_severity": "high",
	}
	raw, _ := json.Marshal(payload)

	req := httptest.NewRequest(http.MethodPost, "/api/scan/source", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/scan/source status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}

	var res analyzer.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if res.Target != "vault.gno" {
		t.Fatalf("Target = %q, want vault.gno", res.Target)
	}
	if res.FilesScanned != 1 {
		t.Fatalf("FilesScanned = %d, want 1", res.FilesScanned)
	}
	// Only the High rule should survive min_severity="high".
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "AEG901" {
		t.Fatalf("Findings = %+v, want single AEG901 finding", res.Findings)
	}
}

func TestHandleScanRealm_AgainstMockRPC(t *testing.T) {
	const realm = "gno.land/r/demo/vault"
	const src = "package vault\n\nfunc Unsafe() {}\n"

	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dataParam, _ := strconv.Unquote(r.URL.Query().Get("data"))
		var out string
		switch dataParam {
		case realm:
			out = "vault.gno\ngno.mod\n"
		case realm + "/vault.gno":
			out = src
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"response": map[string]any{
					"ResponseBase": map[string]any{"Data": b64(out)},
				},
			},
		})
	}))
	defer rpcSrv.Close()

	h := NewHandler(newTestEngine(), config.Default())
	raw, _ := json.Marshal(map[string]any{
		"realm_path":   realm,
		"rpc_url":      rpcSrv.URL,
		"min_severity": "info",
	})

	req := httptest.NewRequest(http.MethodPost, "/api/scan/realm", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/scan/realm status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}

	var resp struct {
		Result analyzer.Result   `json:"result"`
		Files  map[string]string `json:"files"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Result.Target != realm {
		t.Fatalf("Result.Target = %q, want %q", resp.Result.Target, realm)
	}
	if resp.Result.FilesScanned != 1 {
		t.Fatalf("FilesScanned = %d, want 1", resp.Result.FilesScanned)
	}
	if len(resp.Result.Findings) != 2 {
		t.Fatalf("len(Findings) = %d, want 2", len(resp.Result.Findings))
	}
	if resp.Files["vault.gno"] != src {
		t.Fatalf("Files[vault.gno] = %q, want %q", resp.Files["vault.gno"], src)
	}
}

func TestHandleScanRealm_CustomFetcherHook(t *testing.T) {
	custom := func(_ context.Context, realmPath, _ string) (*fetcher.FetchResult, error) {
		return &fetcher.FetchResult{
			RealmPath: realmPath,
			Files: map[string][]byte{
				"app.gno": []byte("package app\n\nfunc Safe() {}\n"),
			},
		}, nil
	}

	h := NewHandlerWithFetcher(newTestEngine(), config.Default(), custom)
	raw, _ := json.Marshal(map[string]any{
		"realm_path": "gno.land/r/demo/app",
	})

	req := httptest.NewRequest(http.MethodPost, "/api/scan/realm", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}

	var resp struct {
		Result analyzer.Result   `json:"result"`
		Files  map[string]string `json:"files"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Result.FilesScanned != 1 || len(resp.Result.Findings) != 0 {
		t.Fatalf("unexpected result: %+v", resp.Result)
	}
	if _, ok := resp.Files["app.gno"]; !ok {
		t.Fatalf("expected app.gno in files map")
	}
}

func TestMalformedJSONAndValidationErrors(t *testing.T) {
	h := NewHandler(newTestEngine(), config.Default())

	cases := []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
	}{
		{
			name:       "scan source malformed json",
			method:     http.MethodPost,
			path:       "/api/scan/source",
			body:       `{"source":`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "scan source invalid severity",
			method:     http.MethodPost,
			path:       "/api/scan/source",
			body:       `{"source":"package p","min_severity":"ultra"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "scan source wrong method",
			method:     http.MethodGet,
			path:       "/api/scan/source",
			body:       ``,
			wantStatus: http.StatusMethodNotAllowed,
		},
		{
			name:       "scan realm malformed json",
			method:     http.MethodPost,
			path:       "/api/scan/realm",
			body:       `not-json`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "scan realm missing realm_path",
			method:     http.MethodPost,
			path:       "/api/scan/realm",
			body:       `{"rpc_url":"https://rpc.gno.land:443"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "scan source body exceeds 2MB",
			method:     http.MethodPost,
			path:       "/api/scan/source",
			body:       `{"source":"` + strings.Repeat("a", maxSourceRequestBytes+100) + `"}`,
			wantStatus: http.StatusRequestEntityTooLarge,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestServeGracefulShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, "127.0.0.1:0", newTestEngine(), config.Default())
	}()

	time.Sleep(30 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not shut down after context cancellation")
	}
}
