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
