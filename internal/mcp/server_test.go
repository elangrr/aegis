package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/elangrr/aegis/internal/analyzer"
	"github.com/elangrr/aegis/internal/attest"
	"github.com/elangrr/aegis/internal/config"
	"github.com/elangrr/aegis/internal/fetcher"
	"github.com/elangrr/aegis/internal/rules"
)

const vulnerableRealmSource = `package vault

import "chain/runtime"

var owner address

func SetOwner(cur realm, next address) {
	if runtime.OriginCaller() != owner {
		panic("unauthorized")
	}
	owner = next
}

func Render(path string) string {
	if path == "" {
		panic("empty path")
	}
	return "ok"
}
`

const cleanRealmSource = `package safe

import "chain/runtime"

var owner address

func SetOwner(cur realm, next address) {
	if cur.Previous().Address() != owner {
		panic("unauthorized")
	}
	if !next.IsValid() {
		panic("invalid address")
	}
	owner = next
}

func Render(path string) string {
	return "ok"
}
`

type rawRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func newTestServer() *Server {
	eng := analyzer.NewEngine(rules.All())
	return NewServer(eng, config.Default())
}

func runSession(t *testing.T, srv *Server, lines ...string) []rawRPCResponse {
	t.Helper()
	input := strings.Join(lines, "\n") + "\n"
	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio returned error: %v", err)
	}

	rawOut := strings.TrimSpace(out.String())
	if rawOut == "" {
		return nil
	}
	respLines := strings.Split(rawOut, "\n")
	resps := make([]rawRPCResponse, 0, len(respLines))
	for i, line := range respLines {
		var r rawRPCResponse
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("response line %d is not valid JSON (%q): %v", i, line, err)
		}
		resps = append(resps, r)
	}
	return resps
}

func decodeToolResult(t *testing.T, resp rawRPCResponse, dst any) toolCallResult {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", resp.Error)
	}
	var tr toolCallResult
	if err := json.Unmarshal(resp.Result, &tr); err != nil {
		t.Fatalf("decode toolCallResult: %v (raw: %s)", err, string(resp.Result))
	}
	if len(tr.Content) != 1 || tr.Content[0].Type != "text" {
		t.Fatalf("expected 1 text content block, got %+v", tr.Content)
	}
	if dst != nil && !tr.IsError {
		if err := json.Unmarshal([]byte(tr.Content[0].Text), dst); err != nil {
			t.Fatalf("decode tool JSON payload: %v (text: %s)", err, tr.Content[0].Text)
		}
	}
	return tr
}

func mustMarshalReq(t *testing.T, req map[string]any) string {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	return string(b)
}

func TestLifecycleAndToolsList(t *testing.T) {
	srv := newTestServer()

	resps := runSession(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":"list-1","method":"tools/list"}`,
	)

	// notifications/initialized must produce no response, so 4 inputs -> 3 responses.
	if len(resps) != 3 {
		t.Fatalf("expected 3 responses, got %d", len(resps))
	}

	// 1. initialize
	if string(resps[0].ID) != "1" || resps[0].Error != nil {
		t.Fatalf("unexpected initialize response: %+v", resps[0])
	}
	var initRes struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools map[string]any `json:"tools"`
		} `json:"capabilities"`
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(resps[0].Result, &initRes); err != nil {
		t.Fatalf("unmarshal initialize result: %v", err)
	}
	if initRes.ProtocolVersion != "2024-11-05" {
		t.Errorf("protocolVersion = %q, want 2024-11-05", initRes.ProtocolVersion)
	}
	if initRes.Capabilities.Tools == nil {
		t.Errorf("capabilities.tools should be non-nil object")
	}
	if initRes.ServerInfo.Name != "aegis" || initRes.ServerInfo.Version != "0.1.0" {
		t.Errorf("serverInfo = %+v, want aegis 0.1.0", initRes.ServerInfo)
	}

	// 2. ping
	if string(resps[1].ID) != "2" || resps[1].Error != nil {
		t.Fatalf("unexpected ping response: %+v", resps[1])
	}
	if strings.TrimSpace(string(resps[1].Result)) != "{}" {
		t.Errorf("ping result = %s, want {}", string(resps[1].Result))
	}

	// 3. tools/list
	if string(resps[2].ID) != `"list-1"` || resps[2].Error != nil {
		t.Fatalf("unexpected tools/list response: %+v", resps[2])
	}
	var listRes struct {
		Tools []toolDefinition `json:"tools"`
	}
	if err := json.Unmarshal(resps[2].Result, &listRes); err != nil {
		t.Fatalf("unmarshal tools/list result: %v", err)
	}

	wantTools := map[string]bool{
		"aegis_scan_source": false,
		"aegis_scan_path":   false,
		"aegis_audit_realm": false,
		"aegis_fix":         false,
		"aegis_attest":      false,
	}
	if len(listRes.Tools) != len(wantTools) {
		t.Fatalf("expected %d tools, got %d", len(wantTools), len(listRes.Tools))
	}
	for _, tool := range listRes.Tools {
		if _, ok := wantTools[tool.Name]; !ok {
			t.Errorf("unexpected tool %q", tool.Name)
			continue
		}
		wantTools[tool.Name] = true
		if tool.Description == "" {
			t.Errorf("tool %q has empty description", tool.Name)
		}
		if tool.InputSchema["type"] != "object" {
			t.Errorf("tool %q inputSchema.type = %v, want object", tool.Name, tool.InputSchema["type"])
		}
		props, ok := tool.InputSchema["properties"].(map[string]any)
		if !ok || len(props) == 0 {
			t.Errorf("tool %q inputSchema.properties missing or empty", tool.Name)
		}
	}
	for name, seen := range wantTools {
		if !seen {
			t.Errorf("missing expected tool %q in tools/list", name)
		}
	}
}

func TestToolScanSource(t *testing.T) {
	srv := newTestServer()

	reqVuln := mustMarshalReq(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "aegis_scan_source",
			"arguments": map[string]any{
				"filename": "gno.land/r/demo/vault/vault.gno",
				"source":   vulnerableRealmSource,
			},
		},
	})
	reqCriticalOnly := mustMarshalReq(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "aegis_scan_source",
			"arguments": map[string]any{
				"filename":     "gno.land/r/demo/vault/vault.gno",
				"source":       vulnerableRealmSource,
				"min_severity": "critical",
			},
		},
	})
	reqBadSeverity := mustMarshalReq(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "aegis_scan_source",
			"arguments": map[string]any{
				"source":       cleanRealmSource,
				"min_severity": "bogus",
			},
		},
	})

	resps := runSession(t, srv, reqVuln, reqCriticalOnly, reqBadSeverity)
	if len(resps) != 3 {
		t.Fatalf("expected 3 responses, got %d", len(resps))
	}

	var outVuln scanOutput
	tr := decodeToolResult(t, resps[0], &outVuln)
	if tr.IsError {
		t.Fatalf("expected isError=false, got true: %s", tr.Content[0].Text)
	}
	if outVuln.FilesScanned != 1 {
		t.Errorf("files_scanned = %d, want 1", outVuln.FilesScanned)
	}
	if len(outVuln.Findings) == 0 {
		t.Fatalf("expected findings for vulnerable realm source")
	}
	if outVuln.Score.Score >= 100 || outVuln.Score.Grade == "" {
		t.Errorf("expected degraded score and non-empty grade, got %+v", outVuln.Score)
	}

	var outCrit scanOutput
	trCrit := decodeToolResult(t, resps[1], &outCrit)
	if trCrit.IsError {
		t.Fatalf("unexpected tool error: %s", trCrit.Content[0].Text)
	}
	for _, f := range outCrit.Findings {
		if f.Severity != analyzer.SeverityCritical {
			t.Errorf("expected only critical findings, got %s (%s)", f.Severity, f.RuleID)
		}
	}

	trErr := decodeToolResult(t, resps[2], nil)
	if !trErr.IsError {
		t.Errorf("expected isError=true for invalid min_severity")
	}
}

func TestToolScanPath(t *testing.T) {
	tmpDir := t.TempDir()
	realmDir := filepath.Join(tmpDir, "r", "demo", "vault")
	if err := os.MkdirAll(realmDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(realmDir, "vault.gno"), []byte(vulnerableRealmSource), 0o644); err != nil {
		t.Fatalf("write vault.gno: %v", err)
	}
	if err := os.WriteFile(filepath.Join(realmDir, "vault_test.gno"), []byte(cleanRealmSource), 0o644); err != nil {
		t.Fatalf("write vault_test.gno: %v", err)
	}

	srv := newTestServer()

	reqNoTests := mustMarshalReq(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "aegis_scan_path",
			"arguments": map[string]any{
				"path":          realmDir,
				"include_tests": false,
			},
		},
	})
	reqWithTests := mustMarshalReq(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "aegis_scan_path",
			"arguments": map[string]any{
				"path":          realmDir,
				"include_tests": true,
			},
		},
	})
	reqMissing := mustMarshalReq(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "aegis_scan_path",
			"arguments": map[string]any{
				"path": filepath.Join(tmpDir, "does-not-exist"),
			},
		},
	})

	resps := runSession(t, srv, reqNoTests, reqWithTests, reqMissing)
	if len(resps) != 3 {
		t.Fatalf("expected 3 responses, got %d", len(resps))
	}

	var outNoTests scanOutput
	tr1 := decodeToolResult(t, resps[0], &outNoTests)
	if tr1.IsError {
		t.Fatalf("unexpected error: %s", tr1.Content[0].Text)
	}
	if outNoTests.FilesScanned != 1 {
		t.Errorf("files_scanned without tests = %d, want 1", outNoTests.FilesScanned)
	}
	if len(outNoTests.Findings) == 0 {
		t.Errorf("expected findings in vault.gno")
	}

	var outWithTests scanOutput
	tr2 := decodeToolResult(t, resps[1], &outWithTests)
	if tr2.IsError {
		t.Fatalf("unexpected error: %s", tr2.Content[0].Text)
	}
	if outWithTests.FilesScanned != 2 {
		t.Errorf("files_scanned with tests = %d, want 2", outWithTests.FilesScanned)
	}

	tr3 := decodeToolResult(t, resps[2], nil)
	if !tr3.IsError {
		t.Errorf("expected isError=true for missing path")
	}
}

func TestToolAuditRealmWithMockFetcher(t *testing.T) {
	srv := newTestServer()

	mockFiles := map[string][]byte{
		"vault.gno": []byte(vulnerableRealmSource),
	}
	var gotRealm, gotRPC string
	srv.SetFetcher(func(_ context.Context, realmPath, rpcURL string) (*fetcher.FetchResult, error) {
		gotRealm = realmPath
		gotRPC = rpcURL
		if realmPath == "gno.land/r/fail/boom" {
			return nil, errors.New("rpc unavailable")
		}
		return &fetcher.FetchResult{
			RealmPath: "gno.land/r/demo/vault",
			RPCURL:    rpcURL,
			Files:     mockFiles,
		}, nil
	})

	reqOK := mustMarshalReq(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "aegis_audit_realm",
			"arguments": map[string]any{
				"realm_path": "r/demo/vault",
				"rpc_url":    "https://rpc.example.test:443",
			},
		},
	})
	reqErr := mustMarshalReq(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "aegis_audit_realm",
			"arguments": map[string]any{
				"realm_path": "gno.land/r/fail/boom",
			},
		},
	})

	resps := runSession(t, srv, reqOK, reqErr)
	if len(resps) != 2 {
		t.Fatalf("expected 2 responses, got %d", len(resps))
	}

	var out auditRealmOutput
	tr := decodeToolResult(t, resps[0], &out)
	if tr.IsError {
		t.Fatalf("unexpected error: %s", tr.Content[0].Text)
	}
	if out.RealmPath != "gno.land/r/demo/vault" {
		t.Errorf("realm_path = %q, want gno.land/r/demo/vault", out.RealmPath)
	}
	if out.RPCURL != "https://rpc.example.test:443" {
		t.Errorf("rpc_url = %q, want https://rpc.example.test:443", out.RPCURL)
	}
	if gotRealm != "gno.land/r/fail/boom" {
		t.Errorf("expected second call to reach fetcher, last realm=%q", gotRealm)
	}
	_ = gotRPC

	wantHash := attest.ComputeSourceHash(mockFiles)
	if out.SourceHash != wantHash {
		t.Errorf("source_hash = %q, want %q", out.SourceHash, wantHash)
	}
	if out.FilesScanned != 1 {
		t.Errorf("files_scanned = %d, want 1", out.FilesScanned)
	}
	if len(out.Findings) == 0 {
		t.Errorf("expected findings from mocked vulnerable realm")
	}

	trErr := decodeToolResult(t, resps[1], nil)
	if !trErr.IsError || !strings.Contains(trErr.Content[0].Text, "rpc unavailable") {
		t.Errorf("expected fetch error tool result, got %+v", trErr)
	}
}

func TestToolFix(t *testing.T) {
	srv := newTestServer()

	req := mustMarshalReq(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "aegis_fix",
			"arguments": map[string]any{
				"filename": "gno.land/r/demo/vault/vault.gno",
				"source":   vulnerableRealmSource,
			},
		},
	})

	resps := runSession(t, srv, req)
	if len(resps) != 1 {
		t.Fatalf("expected 1 response, got %d", len(resps))
	}

	var out fixOutput
	tr := decodeToolResult(t, resps[0], &out)
	if tr.IsError {
		t.Fatalf("unexpected error: %s", tr.Content[0].Text)
	}
	if !out.Changed {
		t.Fatalf("expected changed=true")
	}
	if len(out.Applied) == 0 {
		t.Fatalf("expected at least one applied fix")
	}
	if len(out.Diff) == 0 {
		t.Fatalf("expected non-empty unified diff")
	}
	if out.AfterScore.Score <= out.BeforeScore.Score {
		t.Errorf("expected after_score (%d) > before_score (%d)", out.AfterScore.Score, out.BeforeScore.Score)
	}
	if strings.Contains(out.FixedSource, "OriginCaller()") {
		t.Errorf("expected OriginCaller() to be replaced in fixed_source:\n%s", out.FixedSource)
	}
}

func TestToolAttestLocalAndLive(t *testing.T) {
	tmpDir := t.TempDir()
	localFile := filepath.Join(tmpDir, "safe.gno")
	if err := os.WriteFile(localFile, []byte(cleanRealmSource), 0o644); err != nil {
		t.Fatalf("write safe.gno: %v", err)
	}

	srv := newTestServer()
	srv.SetFetcher(func(_ context.Context, realmPath, rpcURL string) (*fetcher.FetchResult, error) {
		return &fetcher.FetchResult{
			RealmPath: realmPath,
			RPCURL:    rpcURL,
			Files: map[string][]byte{
				"vault.gno": []byte(vulnerableRealmSource),
			},
		}, nil
	})

	reqLocal := mustMarshalReq(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "aegis_attest",
			"arguments": map[string]any{
				"realm_path":    "gno.land/r/demo/safe",
				"path":          tmpDir,
				"registry_path": "gno.land/r/custom/aegis",
				"key_name":      "auditor1",
			},
		},
	})
	reqLive := mustMarshalReq(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "aegis_attest",
			"arguments": map[string]any{
				"realm_path": "gno.land/r/demo/vault",
				"rpc_url":    "https://rpc.onyx.testnets.gno.land:443",
			},
		},
	})

	resps := runSession(t, srv, reqLocal, reqLive)
	if len(resps) != 2 {
		t.Fatalf("expected 2 responses, got %d", len(resps))
	}

	// Local attestation
	var localOut attestOutput
	trLocal := decodeToolResult(t, resps[0], &localOut)
	if trLocal.IsError {
		t.Fatalf("unexpected local attest error: %s", trLocal.Content[0].Text)
	}
	if localOut.Attestation.RealmPath != "gno.land/r/demo/safe" {
		t.Errorf("realm_path = %q, want gno.land/r/demo/safe", localOut.Attestation.RealmPath)
	}
	if len(localOut.Attestation.SourceHash) != 64 {
		t.Errorf("expected 64-char sha256 source_hash, got %q", localOut.Attestation.SourceHash)
	}
	if localOut.Attestation.Score.Score != 100 || localOut.Attestation.Score.Grade != "A" {
		t.Errorf("expected clean score 100/A, got %+v", localOut.Attestation.Score)
	}
	if !strings.Contains(localOut.GnokeyCmd, "gnokey maketx call") ||
		!strings.Contains(localOut.GnokeyCmd, "gno.land/r/custom/aegis") ||
		!strings.Contains(localOut.GnokeyCmd, "auditor1") {
		t.Errorf("unexpected gnokey_cmd: %s", localOut.GnokeyCmd)
	}
	if localOut.AdenaPayload.Function != "Publish" ||
		localOut.AdenaPayload.RegistryPath != "gno.land/r/custom/aegis" ||
		len(localOut.AdenaPayload.Messages) != 1 ||
		localOut.AdenaPayload.Messages[0].Type != "/vm.m_call" {
		t.Errorf("unexpected adena_payload: %+v", localOut.AdenaPayload)
	}

	// Live attestation via mock fetcher
	var liveOut attestOutput
	trLive := decodeToolResult(t, resps[1], &liveOut)
	if trLive.IsError {
		t.Fatalf("unexpected live attest error: %s", trLive.Content[0].Text)
	}
	if liveOut.Attestation.RealmPath != "gno.land/r/demo/vault" {
		t.Errorf("live realm_path = %q, want gno.land/r/demo/vault", liveOut.Attestation.RealmPath)
	}
	if len(liveOut.Attestation.SourceHash) != 64 {
		t.Errorf("expected 64-char sha256 source_hash, got %q", liveOut.Attestation.SourceHash)
	}
	if liveOut.Attestation.Score.Score >= 100 {
		t.Errorf("expected degraded score for vulnerable live realm, got %+v", liveOut.Attestation.Score)
	}
	if !strings.Contains(liveOut.GnokeyCmd, "gnokey maketx call") || !strings.Contains(liveOut.GnokeyCmd, "<your-key>") {
		t.Errorf("unexpected live gnokey_cmd: %s", liveOut.GnokeyCmd)
	}
}

func TestJSONRPCErrorHandling(t *testing.T) {
	srv := newTestServer()

	resps := runSession(t, srv,
		`{not valid json`,
		`{"jsonrpc":"2.0","id":10,"method":"unknown/method"}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":"not-an-object"}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"nonexistent_tool","arguments":{}}}`,
	)

	if len(resps) != 4 {
		t.Fatalf("expected 4 error responses, got %d", len(resps))
	}

	if resps[0].Error == nil || resps[0].Error.Code != codeParseError {
		t.Errorf("resp[0] error = %+v, want code %d", resps[0].Error, codeParseError)
	}
	if string(resps[0].ID) != "null" {
		t.Errorf("parse error id = %s, want null", string(resps[0].ID))
	}

	if resps[1].Error == nil || resps[1].Error.Code != codeMethodNotFound {
		t.Errorf("resp[1] error = %+v, want code %d", resps[1].Error, codeMethodNotFound)
	}

	if resps[2].Error == nil || resps[2].Error.Code != codeInvalidParams {
		t.Errorf("resp[2] error = %+v, want code %d", resps[2].Error, codeInvalidParams)
	}

	if resps[3].Error == nil || resps[3].Error.Code != codeInvalidParams {
		t.Errorf("resp[3] error = %+v, want code %d", resps[3].Error, codeInvalidParams)
	}
}
