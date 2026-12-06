package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"go/ast"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/elangrr/aegis/internal/ai"
	"github.com/elangrr/aegis/internal/analyzer"
	"github.com/elangrr/aegis/internal/attest"
	"github.com/elangrr/aegis/internal/config"
	"github.com/elangrr/aegis/internal/explorer"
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
	for _, want := range []string{
		"aegis",
		"Onyx Explorer",
		"Paste .gno Code",
		"Audit Live Realm",
		"Load Vulnerable Example",
		"Inline Annotated Source Viewer",
		"Publish with Adena",
		"Copy gnokey Command",
		"Rule Catalog",
		"Download JSON",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("index.html missing expected text %q", want)
		}
	}
	// Ensure zero external CDN links in embedded HTML.
	for _, forbidden := range []string{
		"<script src=\"http",
		"<link rel=\"stylesheet\" href=\"http",
		"cdn.jsdelivr.net",
		"unpkg.com",
		"fonts.googleapis.com",
	} {
		if strings.Contains(body, forbidden) {
			t.Errorf("index.html contains forbidden external reference %q", forbidden)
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
		dataB64, _ := strconv.Unquote(r.URL.Query().Get("data"))
		decoded, _ := base64.StdEncoding.DecodeString(dataB64)
		dataParam := string(decoded)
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

func TestHandleScanSource_IncludesAttestationFields(t *testing.T) {
	h := NewHandler(newTestEngine(), config.Default())

	raw, _ := json.Marshal(map[string]any{
		"filename": "vault.gno",
		"source":   "package vault\n\nfunc Unsafe() {}\n",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/scan/source", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &rawMap); err != nil {
		t.Fatalf("decode raw map: %v", err)
	}
	for _, key := range []string{"target", "files_scanned", "findings", "score", "source_hash", "gnokey_cmd", "adena_payload"} {
		if _, ok := rawMap[key]; !ok {
			t.Errorf("/api/scan/source response missing key %q", key)
		}
	}
}

func TestHandleScanRealm_IncludesAttestationFields(t *testing.T) {
	custom := func(_ context.Context, realmPath, rpcURL string) (*fetcher.FetchResult, error) {
		return &fetcher.FetchResult{
			RealmPath: realmPath,
			RPCURL:    rpcURL,
			Files: map[string][]byte{
				"vault.gno": []byte("package vault\n\nfunc Unsafe() {}\n"),
			},
		}, nil
	}

	h := NewHandlerWithFetcher(newTestEngine(), config.Default(), custom)
	raw, _ := json.Marshal(map[string]any{
		"realm_path": "gno.land/r/demo/vault",
		"rpc_url":    "https://rpc.onyx.gno.land:443",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/scan/realm", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &rawMap); err != nil {
		t.Fatalf("decode raw map: %v", err)
	}
	for _, key := range []string{"result", "files", "score", "source_hash", "gnokey_cmd", "adena_payload"} {
		if _, ok := rawMap[key]; !ok {
			t.Errorf("/api/scan/realm response missing key %q", key)
		}
	}
}

func TestHandleExplorer_ListAndAuditCache(t *testing.T) {
	custom := func(_ context.Context, realmPath, rpcURL string) (*fetcher.FetchResult, error) {
		return &fetcher.FetchResult{
			RealmPath: realmPath,
			RPCURL:    rpcURL,
			Files: map[string][]byte{
				"boards.gno": []byte("package boards\n\nfunc Unsafe() {}\n"),
			},
		}, nil
	}

	h := NewHandlerWithFetcher(newTestEngine(), config.Default(), custom)

	// 1. Initial GET /api/explorer returns empty realms list + featured + metadata.
	req := httptest.NewRequest(http.MethodGet, "/api/explorer", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/explorer status = %d, want 200", rec.Code)
	}

	var listResp struct {
		Realms       []explorer.RealmSummary `json:"realms"`
		Featured     []string                `json:"featured"`
		RPCURL       string                  `json:"rpc_url"`
		RegistryPath string                  `json:"registry_path"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode /api/explorer: %v", err)
	}
	if len(listResp.Realms) != 0 {
		t.Fatalf("expected 0 cached realms initially, got %d", len(listResp.Realms))
	}
	if listResp.Featured == nil {
		t.Fatal("expected non-nil featured slice in JSON response")
	}
	if listResp.RegistryPath != attest.DefaultRegistryPath {
		t.Fatalf("registry_path = %q, want %q", listResp.RegistryPath, attest.DefaultRegistryPath)
	}

	// 2. POST /api/explorer/audit audits and caches the realm.
	auditBody, _ := json.Marshal(map[string]any{
		"realm_path": "gno.land/r/demo/boards",
		"rpc_url":    "https://rpc.onyx.gno.land:443",
	})
	auditReq := httptest.NewRequest(http.MethodPost, "/api/explorer/audit", bytes.NewReader(auditBody))
	auditRec := httptest.NewRecorder()
	h.ServeHTTP(auditRec, auditReq)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("POST /api/explorer/audit status = %d, want 200 (body: %s)", auditRec.Code, auditRec.Body.String())
	}

	var auditResp struct {
		explorer.RealmSummary
		Attestation  attest.Attestation  `json:"attestation"`
		GnokeyCmd    string              `json:"gnokey_cmd"`
		AdenaPayload attest.AdenaPayload `json:"adena_payload"`
	}
	if err := json.Unmarshal(auditRec.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("decode /api/explorer/audit: %v", err)
	}
	if auditResp.RealmPath != "gno.land/r/demo/boards" {
		t.Fatalf("RealmPath = %q, want gno.land/r/demo/boards", auditResp.RealmPath)
	}
	if auditResp.FilesScanned != 1 || len(auditResp.Findings) != 2 {
		t.Fatalf("unexpected audit counts: files=%d findings=%d", auditResp.FilesScanned, len(auditResp.Findings))
	}
	if auditResp.Attestation.RealmPath != "gno.land/r/demo/boards" {
		t.Fatalf("Attestation.RealmPath = %q, want gno.land/r/demo/boards", auditResp.Attestation.RealmPath)
	}

	// 3. Subsequent GET /api/explorer returns the cached realm.
	req2 := httptest.NewRequest(http.MethodGet, "/api/explorer", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET /api/explorer (2) status = %d, want 200", rec2.Code)
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode /api/explorer (2): %v", err)
	}
	if len(listResp.Realms) != 1 || listResp.Realms[0].RealmPath != "gno.land/r/demo/boards" {
		t.Fatalf("expected cached gno.land/r/demo/boards, got %+v", listResp.Realms)
	}

	// 4. Method and validation errors.
	badMethod := httptest.NewRequest(http.MethodPost, "/api/explorer", nil)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badMethod)
	if badRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/explorer status = %d, want 405", badRec.Code)
	}

	missingPath := httptest.NewRequest(http.MethodPost, "/api/explorer/audit", strings.NewReader(`{"rpc_url":"https://rpc.onyx.gno.land:443"}`))
	missingRec := httptest.NewRecorder()
	h.ServeHTTP(missingRec, missingPath)
	if missingRec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/explorer/audit missing realm_path status = %d, want 400", missingRec.Code)
	}
}

func TestHandleAttestPayload(t *testing.T) {
	h := NewHandler(newTestEngine(), config.Default())

	body, _ := json.Marshal(map[string]any{
		"realm_path": "gno.land/r/demo/vault",
		"files": map[string]string{
			"vault.gno": "package vault\n\nfunc Unsafe() {}\n",
		},
		"registry_path": "gno.land/r/fluxen/aegis",
		"rpc_url":       "https://rpc.onyx.gno.land:443",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/attest/payload", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/attest/payload status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}

	var resp struct {
		Attestation  attest.Attestation  `json:"attestation"`
		GnokeyCmd    string              `json:"gnokey_cmd"`
		AdenaPayload attest.AdenaPayload `json:"adena_payload"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode /api/attest/payload: %v", err)
	}
	if resp.Attestation.RealmPath != "gno.land/r/demo/vault" {
		t.Fatalf("Attestation.RealmPath = %q, want gno.land/r/demo/vault", resp.Attestation.RealmPath)
	}
	if resp.Attestation.FilesScanned != 1 {
		t.Fatalf("Attestation.FilesScanned = %d, want 1", resp.Attestation.FilesScanned)
	}

	// Validation & method errors.
	for _, tc := range []struct {
		name   string
		method string
		body   string
		want   int
	}{
		{"wrong method", http.MethodGet, "", http.StatusMethodNotAllowed},
		{"missing realm_path", http.MethodPost, `{"files":{"a.gno":"package a"}}`, http.StatusBadRequest},
		{"empty files", http.MethodPost, `{"realm_path":"gno.land/r/demo/a","files":{}}`, http.StatusBadRequest},
		{"malformed json", http.MethodPost, `{bad`, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/api/attest/payload", strings.NewReader(tc.body))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d (body: %s)", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

func TestHandleFix(t *testing.T) {
	h := NewHandler(newTestEngine(), config.Default())

	src := "package vault\n\nfunc Unsafe() {}\n"
	body, _ := json.Marshal(map[string]any{
		"filename":     "vault.gno",
		"source":       src,
		"rule_id":      "",
		"line":         0,
		"min_severity": "info",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/fix", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/fix status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &rawMap); err != nil {
		t.Fatalf("decode raw map: %v", err)
	}
	for _, key := range []string{
		"original", "fixed", "changed", "applied", "diff",
		"result", "score", "source_hash", "attestation", "gnokey_cmd", "adena_payload",
	} {
		if _, ok := rawMap[key]; !ok {
			t.Errorf("/api/fix response missing key %q", key)
		}
	}

	var resp fixResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode fixResponse: %v", err)
	}
	if resp.Original != src {
		t.Errorf("Original = %q, want %q", resp.Original, src)
	}
	if resp.Result == nil || resp.Result.Target != "vault.gno" || resp.Result.FilesScanned != 1 {
		t.Fatalf("unexpected Result: %+v", resp.Result)
	}
	if len(resp.Result.Findings) != 2 {
		t.Fatalf("len(Findings) = %d, want 2", len(resp.Result.Findings))
	}
	if resp.SourceHash == "" {
		t.Errorf("expected non-empty source_hash")
	}

	// Method & validation errors.
	for _, tc := range []struct {
		name   string
		method string
		body   string
		want   int
	}{
		{"wrong method", http.MethodGet, "", http.StatusMethodNotAllowed},
		{"malformed json", http.MethodPost, `{"source":`, http.StatusBadRequest},
		{"invalid severity", http.MethodPost, `{"source":"package p","min_severity":"ultra"}`, http.StatusBadRequest},
		{"oversized body", http.MethodPost, `{"source":"` + strings.Repeat("a", maxSourceRequestBytes+100) + `"}`, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/api/fix", strings.NewReader(tc.body))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d (body: %s)", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

func TestHandleWorkspaceList(t *testing.T) {
	t.Run("disabled by default", func(t *testing.T) {
		h := NewHandler(newTestEngine(), config.Default())
		req := httptest.NewRequest(http.MethodGet, "/api/workspace/list", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var resp workspaceListResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if resp.Enabled {
			t.Fatalf("expected enabled=false when workspace is not configured")
		}
		if resp.Root != "" || resp.Current != "" || resp.Parent != "" || len(resp.Entries) != 0 {
			t.Fatalf("unexpected disabled response: %+v", resp)
		}
	})

	t.Run("enabled lists dirs first, skips hidden/vendor, rejects traversal and symlink escape", func(t *testing.T) {
		ws := t.TempDir()
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "secret.gno"), []byte("package secret\n"), 0644); err != nil {
			t.Fatal(err)
		}

		// Create directories and files.
		for _, dir := range []string{
			".git",
			"node_modules",
			"target",
			"vendor",
			"alpha",
			filepath.Join("zeta", "nested"),
		} {
			if err := os.MkdirAll(filepath.Join(ws, dir), 0755); err != nil {
				t.Fatal(err)
			}
		}
		for rel, content := range map[string]string{
			"root.gno":             "package root\n",
			"README.md":            "# ignored\n",
			"alpha/one.gno":        "package alpha\n",
			"alpha/two.gno":        "package alpha\n",
			"alpha/notes.txt":      "ignored\n",
			"zeta/nested/deep.gno": "package nested\n",
			"node_modules/bad.gno": "package bad\n",
		} {
			if err := os.WriteFile(filepath.Join(ws, rel), []byte(content), 0644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(outside, filepath.Join(ws, "escape_link")); err != nil {
			t.Fatal(err)
		}

		h := NewHandlerWithOptions(newTestEngine(), config.Default(), Options{WorkspaceDir: ws})

		// List root.
		req := httptest.NewRequest(http.MethodGet, "/api/workspace/list", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("root list status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
		}
		var rootResp workspaceListResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &rootResp); err != nil {
			t.Fatalf("decode root list: %v", err)
		}
		if !rootResp.Enabled || rootResp.Current != "" || rootResp.Parent != "" {
			t.Fatalf("unexpected root metadata: %+v", rootResp)
		}
		if len(rootResp.Entries) != 3 {
			t.Fatalf("expected 3 entries (alpha, zeta, root.gno), got %+v", rootResp.Entries)
		}
		if rootResp.Entries[0].Name != "alpha" || !rootResp.Entries[0].IsDir || rootResp.Entries[0].GnoCount != 2 {
			t.Errorf("entry[0] = %+v, want dir alpha with gno_count=2", rootResp.Entries[0])
		}
		if rootResp.Entries[1].Name != "zeta" || !rootResp.Entries[1].IsDir || rootResp.Entries[1].GnoCount != 0 {
			t.Errorf("entry[1] = %+v, want dir zeta with gno_count=0", rootResp.Entries[1])
		}
		if rootResp.Entries[2].Name != "root.gno" || rootResp.Entries[2].IsDir {
			t.Errorf("entry[2] = %+v, want file root.gno", rootResp.Entries[2])
		}

		// List nested subdirectory.
		nestedReq := httptest.NewRequest(http.MethodGet, "/api/workspace/list?path=zeta/nested", nil)
		nestedRec := httptest.NewRecorder()
		h.ServeHTTP(nestedRec, nestedReq)
		if nestedRec.Code != http.StatusOK {
			t.Fatalf("nested list status = %d, want 200 (body: %s)", nestedRec.Code, nestedRec.Body.String())
		}
		var nestedResp workspaceListResponse
		if err := json.Unmarshal(nestedRec.Body.Bytes(), &nestedResp); err != nil {
			t.Fatalf("decode nested list: %v", err)
		}
		if nestedResp.Current != "zeta/nested" || nestedResp.Parent != "zeta" {
			t.Errorf("nested current/parent = %q/%q, want zeta/nested and zeta", nestedResp.Current, nestedResp.Parent)
		}
		if len(nestedResp.Entries) != 1 || nestedResp.Entries[0].Path != "zeta/nested/deep.gno" {
			t.Errorf("unexpected nested entries: %+v", nestedResp.Entries)
		}

		// Traversal & symlink escape rejections.
		for _, badPath := range []string{"..", "../etc", "alpha/../../etc", "/etc", "escape_link"} {
			r := httptest.NewRequest(http.MethodGet, "/api/workspace/list?path="+badPath, nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Errorf("GET /api/workspace/list?path=%s status = %d, want 400 (body: %s)", badPath, w.Code, w.Body.String())
			}
		}

		// Wrong method.
		badMethod := httptest.NewRequest(http.MethodPost, "/api/workspace/list", nil)
		badRec := httptest.NewRecorder()
		h.ServeHTTP(badRec, badMethod)
		if badRec.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST /api/workspace/list status = %d, want 405", badRec.Code)
		}
	})
}

func TestHandleWorkspaceScan(t *testing.T) {
	t.Run("disabled returns 403", func(t *testing.T) {
		h := NewHandler(newTestEngine(), config.Default())
		req := httptest.NewRequest(http.MethodPost, "/api/workspace/scan", strings.NewReader(`{"path":""}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (body: %s)", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "-workspace") {
			t.Errorf("expected -workspace hint in error body, got %s", rec.Body.String())
		}
	})

	t.Run("scans directory and single file, rejects traversal and symlink escape", func(t *testing.T) {
		ws := t.TempDir()
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "escape.gno"), []byte("package escape\n"), 0644); err != nil {
			t.Fatal(err)
		}

		realmDir := filepath.Join(ws, "demo", "vault")
		if err := os.MkdirAll(realmDir, 0755); err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string]string{
			"vault.gno":          "package vault\n\nfunc Unsafe() {}\n",
			"helper.gno":         "package vault\n\nfunc Safe() {}\n",
			"vault_test.gno":     "package vault\n\nfunc Unsafe() {}\n",
			"vault_filetest.gno": "package vault\n\nfunc Unsafe() {}\n",
		} {
			if err := os.WriteFile(filepath.Join(realmDir, name), []byte(content), 0644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(outside, filepath.Join(ws, "escape_dir")); err != nil {
			t.Fatal(err)
		}

		h := NewHandlerWithOptions(newTestEngine(), config.Default(), Options{WorkspaceDir: ws})

		// 1. Scan directory (skips *_test.gno and *_filetest.gno).
		body, _ := json.Marshal(map[string]any{
			"path":         "demo/vault",
			"min_severity": "info",
		})
		req := httptest.NewRequest(http.MethodPost, "/api/workspace/scan", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/workspace/scan status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
		}

		var resp scanRealmResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode scan response: %v", err)
		}
		if resp.Result == nil || resp.Result.FilesScanned != 2 {
			t.Fatalf("expected 2 files scanned (excluding tests), got %+v", resp.Result)
		}
		if len(resp.Files) != 2 {
			t.Fatalf("expected 2 files in response map, got %d", len(resp.Files))
		}
		if len(resp.Result.Findings) != 2 {
			t.Fatalf("expected 2 findings from vault.gno, got %d", len(resp.Result.Findings))
		}
		if resp.SourceHash == "" || resp.GnokeyCmd == "" || resp.Attestation.RealmPath != "demo/vault" {
			t.Errorf("incomplete attestation fields: hash=%q cmd=%q realm=%q", resp.SourceHash, resp.GnokeyCmd, resp.Attestation.RealmPath)
		}

		// 2. Scan single .gno file.
		fileBody, _ := json.Marshal(map[string]any{
			"path":         "demo/vault/vault.gno",
			"min_severity": "high",
		})
		fileReq := httptest.NewRequest(http.MethodPost, "/api/workspace/scan", bytes.NewReader(fileBody))
		fileRec := httptest.NewRecorder()
		h.ServeHTTP(fileRec, fileReq)
		if fileRec.Code != http.StatusOK {
			t.Fatalf("single file scan status = %d, want 200 (body: %s)", fileRec.Code, fileRec.Body.String())
		}
		var fileResp scanRealmResponse
		if err := json.Unmarshal(fileRec.Body.Bytes(), &fileResp); err != nil {
			t.Fatalf("decode single file response: %v", err)
		}
		if fileResp.Result.FilesScanned != 1 || len(fileResp.Result.Findings) != 1 || fileResp.Result.Findings[0].RuleID != "AEG901" {
			t.Fatalf("unexpected single file result: %+v", fileResp.Result)
		}

		// 3. Traversal and symlink escape rejected with 400.
		for _, badPath := range []string{"..", "../etc", "demo/../../etc", "/etc/passwd", "escape_dir", "escape_dir/escape.gno"} {
			raw, _ := json.Marshal(map[string]any{"path": badPath})
			r := httptest.NewRequest(http.MethodPost, "/api/workspace/scan", bytes.NewReader(raw))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Errorf("POST /api/workspace/scan path=%q status = %d, want 400 (body: %s)", badPath, w.Code, w.Body.String())
			}
		}

		// 4. Cap at 64 files.
		manyDir := filepath.Join(ws, "many")
		if err := os.MkdirAll(manyDir, 0755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 70; i++ {
			p := filepath.Join(manyDir, fmt.Sprintf("f%02d.gno", i))
			if err := os.WriteFile(p, []byte("package many\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		manyBody, _ := json.Marshal(map[string]any{"path": "many"})
		manyReq := httptest.NewRequest(http.MethodPost, "/api/workspace/scan", bytes.NewReader(manyBody))
		manyRec := httptest.NewRecorder()
		h.ServeHTTP(manyRec, manyReq)
		if manyRec.Code != http.StatusOK {
			t.Fatalf("many scan status = %d, want 200 (body: %s)", manyRec.Code, manyRec.Body.String())
		}
		var manyResp scanRealmResponse
		if err := json.Unmarshal(manyRec.Body.Bytes(), &manyResp); err != nil {
			t.Fatalf("decode many response: %v", err)
		}
		if len(manyResp.Files) != maxWorkspaceScanFiles {
			t.Fatalf("len(Files) = %d, want capped at %d", len(manyResp.Files), maxWorkspaceScanFiles)
		}
	})
}

func TestServeWithOptionsGracefulShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ServeWithOptions(ctx, "127.0.0.1:0", newTestEngine(), config.Default(), Options{WorkspaceDir: t.TempDir()})
	}()

	time.Sleep(30 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeWithOptions returned unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeWithOptions did not shut down after context cancellation")
	}
}

func TestHandleAIReview(t *testing.T) {
	t.Run("plumbs X-Aegis-AI-Key header and returns AI findings", func(t *testing.T) {
		var captured ai.ReviewRequest
		mockReviewer := func(_ context.Context, req ai.ReviewRequest) (*ai.ReviewResponse, error) {
			captured = req
			return &ai.ReviewResponse{
				Provider: req.Provider,
				Model:    "gpt-4o-mini",
				Summary:  "Reviewed 1 file.",
				Findings: []ai.Finding{
					{
						Title:           "Rounding favors borrower",
						Severity:        "high",
						File:            "vault.gno",
						Line:            12,
						Explanation:     "Integer division truncates fee to zero for small withdrawals.",
						ExploitScenario: "Attacker loops tiny withdrawals to bypass fees.",
						Recommendation:  "Round fees up or enforce a minimum fee.",
					},
				},
			}, nil
		}

		h := NewHandlerWithOptions(newTestEngine(), config.Default(), Options{AIReviewer: mockReviewer})
		body, _ := json.Marshal(map[string]any{
			"provider": "openai",
			"model":    "gpt-4o-mini",
			"files": map[string]string{
				"vault.gno": "package vault\n\nfunc Withdraw() {}\n",
			},
			"static_findings": []analyzer.Finding{
				{RuleID: "AEG001", Title: "Missing auth", Severity: analyzer.SeverityHigh, File: "vault.gno", Line: 3},
			},
		})

		req := httptest.NewRequest(http.MethodPost, "/api/ai/review", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Aegis-AI-Key", "sk-test-secret-value")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/ai/review status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
		}
		if captured.Provider != ai.ProviderOpenAI {
			t.Errorf("captured.Provider = %q, want openai", captured.Provider)
		}
		if captured.APIKey != "sk-test-secret-value" {
			t.Errorf("captured.APIKey mismatch: got %q", captured.APIKey)
		}
		if len(captured.Files) != 1 || len(captured.StaticFindings) != 1 {
			t.Errorf("unexpected captured files/findings: %d / %d", len(captured.Files), len(captured.StaticFindings))
		}
		if strings.Contains(rec.Body.String(), "sk-test-secret-value") {
			t.Fatalf("response body leaked API key!")
		}

		var resp ai.ReviewResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.Provider != ai.ProviderOpenAI || len(resp.Findings) != 1 || resp.Findings[0].Title != "Rounding favors borrower" {
			t.Fatalf("unexpected response: %+v", resp)
		}
	})

	t.Run("redacts API key from reviewer errors", func(t *testing.T) {
		mockReviewer := func(_ context.Context, req ai.ReviewRequest) (*ai.ReviewResponse, error) {
			return nil, fmt.Errorf("upstream rejected key %s", req.APIKey)
		}
		h := NewHandlerWithOptions(newTestEngine(), config.Default(), Options{AIReviewer: mockReviewer})
		req := httptest.NewRequest(http.MethodPost, "/api/ai/review", strings.NewReader(`{"provider":"anthropic","files":{"a.gno":"package a"}}`))
		req.Header.Set("X-Aegis-AI-Key", "test-ai-key-do-not-leak")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502 (body: %s)", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "test-ai-key-do-not-leak") {
			t.Fatalf("error response leaked API key: %s", rec.Body.String())
		}
	})

	t.Run("ollama allowed without API key", func(t *testing.T) {
		called := false
		mockReviewer := func(_ context.Context, req ai.ReviewRequest) (*ai.ReviewResponse, error) {
			called = true
			return &ai.ReviewResponse{Provider: req.Provider, Model: req.Model}, nil
		}
		h := NewHandlerWithOptions(newTestEngine(), config.Default(), Options{AIReviewer: mockReviewer})
		req := httptest.NewRequest(http.MethodPost, "/api/ai/review", strings.NewReader(`{"provider":"ollama","model":"llama3","files":{"a.gno":"package a"}}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || !called {
			t.Fatalf("status = %d, called = %v (body: %s)", rec.Code, called, rec.Body.String())
		}
	})

	t.Run("method and validation errors", func(t *testing.T) {
		h := NewHandlerWithOptions(newTestEngine(), config.Default(), Options{
			AIReviewer: func(_ context.Context, req ai.ReviewRequest) (*ai.ReviewResponse, error) {
				return &ai.ReviewResponse{Provider: req.Provider}, nil
			},
		})
		for _, tc := range []struct {
			name   string
			method string
			body   string
			apiKey string
			want   int
		}{
			{"wrong method", http.MethodGet, "", "", http.StatusMethodNotAllowed},
			{"malformed json", http.MethodPost, `{bad`, "k", http.StatusBadRequest},
			{"unsupported provider", http.MethodPost, `{"provider":"unknown","files":{"a.gno":"package a"}}`, "k", http.StatusBadRequest},
			{"empty files", http.MethodPost, `{"provider":"openai","files":{}}`, "k", http.StatusBadRequest},
			{"missing api key for openai", http.MethodPost, `{"provider":"openai","files":{"a.gno":"package a"}}`, "", http.StatusBadRequest},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := httptest.NewRequest(tc.method, "/api/ai/review", strings.NewReader(tc.body))
				if tc.apiKey != "" {
					r.Header.Set("X-Aegis-AI-Key", tc.apiKey)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != tc.want {
					t.Fatalf("status = %d, want %d (body: %s)", w.Code, tc.want, w.Body.String())
				}
			})
		}
	})
}
