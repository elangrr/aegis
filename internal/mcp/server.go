package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/elangrr/aegis/internal/analyzer"
	"github.com/elangrr/aegis/internal/attest"
	"github.com/elangrr/aegis/internal/config"
	"github.com/elangrr/aegis/internal/fetcher"
	"github.com/elangrr/aegis/internal/fixer"
)

const (
	protocolVersion = "2024-11-05"
	serverName      = "aegis"
	serverVersion   = "0.1.0"

	maxScannerTokenSize = 4 << 20 // 4 MiB

	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
)

// FetchRealmFunc fetches a live Gno.land realm over read-only RPC.
type FetchRealmFunc func(ctx context.Context, realmPath string, rpcURL string) (*fetcher.FetchResult, error)

// Server implements a zero-dependency stdio JSON-RPC 2.0 MCP server for aegis.
type Server struct {
	engine  *analyzer.Engine
	cfg     config.Config
	fetcher FetchRealmFunc
	writeMu sync.Mutex
}

// NewServer creates an MCP server backed by the given analyzer engine and config.
func NewServer(engine *analyzer.Engine, cfg config.Config) *Server {
	return &Server{
		engine:  engine,
		cfg:     cfg,
		fetcher: fetcher.FetchRealm,
	}
}

// SetFetcher overrides the realm fetcher function (primarily for unit tests).
// Passing nil restores the default fetcher.FetchRealm.
func (s *Server) SetFetcher(fn FetchRealmFunc) {
	if fn == nil {
		s.fetcher = fetcher.FetchRealm
		return
	}
	s.fetcher = fn
}

func (s *Server) fetchRealm(ctx context.Context, realmPath, rpcURL string) (*fetcher.FetchResult, error) {
	fn := s.fetcher
	if fn == nil {
		fn = fetcher.FetchRealm
	}
	return fn(ctx, realmPath, rpcURL)
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 requests from in and writes responses to out.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}

	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), maxScannerTokenSize)

	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}

		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		if err := s.handleLine(ctx, line, out); err != nil {
			return err
		}
	}

	if err := scanner.Err(); err != nil {
		return err
	}
	return ctx.Err()
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func hasID(id json.RawMessage) bool {
	return len(bytes.TrimSpace(id)) > 0
}

func (s *Server) handleLine(ctx context.Context, line []byte, out io.Writer) error {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return s.writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error: &rpcError{
				Code:    codeParseError,
				Message: "parse error",
				Data:    err.Error(),
			},
		})
	}

	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		id := req.ID
		if !hasID(id) {
			id = json.RawMessage("null")
		}
		return s.writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error: &rpcError{
				Code:    codeInvalidRequest,
				Message: "invalid jsonrpc version",
			},
		})
	}

	if strings.TrimSpace(req.Method) == "" {
		id := req.ID
		if !hasID(id) {
			id = json.RawMessage("null")
		}
		return s.writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error: &rpcError{
				Code:    codeInvalidRequest,
				Message: "missing method",
			},
		})
	}

	// Notifications carry no id and must not receive a response.
	if !hasID(req.ID) {
		switch req.Method {
		case "notifications/initialized":
			return nil
		default:
			if strings.HasPrefix(req.Method, "notifications/") {
				return nil
			}
			return nil
		}
	}

	var (
		result any
		rpcErr *rpcError
	)

	switch req.Method {
	case "initialize":
		result = handleInitialize()
	case "ping":
		result = map[string]any{}
	case "tools/list":
		result = handleToolsList()
	case "tools/call":
		result, rpcErr = s.handleToolsCall(ctx, req.Params)
	default:
		rpcErr = &rpcError{
			Code:    codeMethodNotFound,
			Message: fmt.Sprintf("method not found: %s", req.Method),
		}
	}

	resp := rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
	}
	if rpcErr != nil {
		resp.Error = rpcErr
	} else {
		resp.Result = result
	}
	return s.writeResponse(out, resp)
}

func (s *Server) writeResponse(out io.Writer, resp rpcResponse) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(resp); err != nil {
		return fmt.Errorf("encode json-rpc response: %w", err)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := out.Write(buf.Bytes())
	return err
}

func handleInitialize() map[string]any {
	return map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities": map[string]any{
			"tools": map[string]any{},
		},
		"serverInfo": map[string]any{
			"name":    serverName,
			"version": serverVersion,
		},
	}
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func handleToolsList() map[string]any {
	return map[string]any{
		"tools": []toolDefinition{
			{
				Name:        "aegis_scan_source",
				Description: "Analyze raw Gno (.gno) source code in memory and return security findings plus deterministic score and grade.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"filename": map[string]any{
							"type":        "string",
							"description": "Optional virtual filename (e.g. gno.land/r/demo/vault/vault.gno). Defaults to source.gno.",
						},
						"source": map[string]any{
							"type":        "string",
							"description": "Gno source code to analyze.",
						},
						"min_severity": map[string]any{
							"type":        "string",
							"description": "Minimum severity to report: info, low, medium, high, or critical.",
							"enum":        []string{"info", "low", "medium", "high", "critical"},
						},
					},
					"required": []string{"source"},
				},
			},
			{
				Name:        "aegis_scan_path",
				Description: "Analyze a local .gno file or directory and return security findings plus deterministic score and grade.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"path": map[string]any{
							"type":        "string",
							"description": "Path to a local .gno file or directory.",
						},
						"min_severity": map[string]any{
							"type":        "string",
							"description": "Minimum severity to report: info, low, medium, high, or critical.",
							"enum":        []string{"info", "low", "medium", "high", "critical"},
						},
						"include_tests": map[string]any{
							"type":        "boolean",
							"description": "Include *_test.gno files in the scan.",
						},
					},
					"required": []string{"path"},
				},
			},
			{
				Name:        "aegis_audit_realm",
				Description: "Fetch a live Gno.land realm over read-only RPC, analyze its .gno files, and return findings, score/grade, and deterministic SHA-256 source hash.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"realm_path": map[string]any{
							"type":        "string",
							"description": "Live Gno.land realm or package path (e.g. gno.land/r/demo/boards).",
						},
						"rpc_url": map[string]any{
							"type":        "string",
							"description": "Optional Tendermint2 RPC endpoint URL. Defaults to server config RPC URL.",
						},
						"min_severity": map[string]any{
							"type":        "string",
							"description": "Minimum severity to report: info, low, medium, high, or critical.",
							"enum":        []string{"info", "low", "medium", "high", "critical"},
						},
					},
					"required": []string{"realm_path"},
				},
			},
			{
				Name:        "aegis_fix",
				Description: "Scan Gno source code, apply deterministic auto-fixes, re-scan the fixed code, and return the fixed source, applied fixes, unified diff, and before/after scores.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"filename": map[string]any{
							"type":        "string",
							"description": "Optional virtual filename (e.g. gno.land/r/demo/vault/vault.gno). Defaults to source.gno.",
						},
						"source": map[string]any{
							"type":        "string",
							"description": "Gno source code to scan and auto-fix.",
						},
						"rule_id": map[string]any{
							"type":        "string",
							"description": "Optional rule ID (e.g. AEG001) to restrict auto-fixing.",
						},
						"line": map[string]any{
							"type":        "integer",
							"description": "Optional 1-based line number to restrict auto-fixing.",
						},
					},
					"required": []string{"source"},
				},
			},
			{
				Name:        "aegis_attest",
				Description: "Compute a deterministic SHA-256 source hash, security score/grade, key-free gnokey maketx call command, and Adena DoContract payload for a local path or live realm.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"realm_path": map[string]any{
							"type":        "string",
							"description": "Gno.land realm path to attest (e.g. gno.land/r/demo/vault).",
						},
						"path": map[string]any{
							"type":        "string",
							"description": "Optional local .gno file or directory path. When omitted, fetches live realm over RPC.",
						},
						"rpc_url": map[string]any{
							"type":        "string",
							"description": "Optional Tendermint2 RPC endpoint URL.",
						},
						"registry_path": map[string]any{
							"type":        "string",
							"description": "Optional on-chain Aegis Registry realm path.",
						},
						"key_name": map[string]any{
							"type":        "string",
							"description": "Optional gnokey account name placeholder for the generated command.",
						},
					},
					"required": []string{"realm_path"},
				},
			},
		},
	}
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolCallResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError"`
}

func (s *Server) handleToolsCall(ctx context.Context, rawParams json.RawMessage) (any, *rpcError) {
	if len(bytes.TrimSpace(rawParams)) == 0 {
		return nil, &rpcError{
			Code:    codeInvalidParams,
			Message: "missing params for tools/call",
		}
	}

	var params toolCallParams
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return nil, &rpcError{
			Code:    codeInvalidParams,
			Message: "invalid params for tools/call",
			Data:    err.Error(),
		}
	}
	if strings.TrimSpace(params.Name) == "" {
		return nil, &rpcError{
			Code:    codeInvalidParams,
			Message: "missing tool name",
		}
	}

	var (
		payload any
		err     error
	)

	switch params.Name {
	case "aegis_scan_source":
		payload, err = s.toolScanSource(params.Arguments)
	case "aegis_scan_path":
		payload, err = s.toolScanPath(params.Arguments)
	case "aegis_audit_realm":
		payload, err = s.toolAuditRealm(ctx, params.Arguments)
	case "aegis_fix":
		payload, err = s.toolFix(params.Arguments)
	case "aegis_attest":
		payload, err = s.toolAttest(ctx, params.Arguments)
	default:
		return nil, &rpcError{
			Code:    codeInvalidParams,
			Message: fmt.Sprintf("unknown tool: %s", params.Name),
		}
	}

	if err != nil {
		return toolCallResult{
			Content: []toolContent{
				{
					Type: "text",
					Text: err.Error(),
				},
			},
			IsError: true,
		}, nil
	}

	pretty, marshalErr := marshalPrettyJSON(payload)
	if marshalErr != nil {
		return toolCallResult{
			Content: []toolContent{
				{
					Type: "text",
					Text: fmt.Sprintf("marshal tool result: %v", marshalErr),
				},
			},
			IsError: true,
		}, nil
	}

	return toolCallResult{
		Content: []toolContent{
			{
				Type: "text",
				Text: pretty,
			},
		},
		IsError: false,
	}, nil
}

func marshalPrettyJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

func decodeToolArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return fmt.Errorf("invalid tool arguments: %w", err)
	}
	return nil
}

func (s *Server) buildOptions(minSeverityOverride string, includeTestsOverride *bool) (analyzer.Options, error) {
	minSev := s.cfg.MinSeverity
	if strings.TrimSpace(minSeverityOverride) != "" {
		parsed, ok := analyzer.ParseSeverity(minSeverityOverride)
		if !ok {
			return analyzer.Options{}, fmt.Errorf("invalid min_severity %q (expected info, low, medium, high, or critical)", minSeverityOverride)
		}
		minSev = parsed
	}

	disabled := make(map[string]bool, len(s.cfg.DisabledRules))
	for _, id := range s.cfg.DisabledRules {
		if trimmed := strings.ToUpper(strings.TrimSpace(id)); trimmed != "" {
			disabled[trimmed] = true
		}
	}

	overrides := make(map[string]analyzer.Severity, len(s.cfg.SeverityOverrides))
	for k, v := range s.cfg.SeverityOverrides {
		if trimmed := strings.ToUpper(strings.TrimSpace(k)); trimmed != "" {
			overrides[trimmed] = v
		}
	}

	includeTests := s.cfg.IncludeTests
	if includeTestsOverride != nil {
		includeTests = *includeTestsOverride
	}

	return analyzer.Options{
		MinSeverity:       minSev,
		DisabledRules:     disabled,
		SeverityOverrides: overrides,
		IncludeTests:      includeTests,
		IsExcluded:        s.cfg.IsExcluded,
	}, nil
}

func (s *Server) resolveRPCURL(override string) string {
	if u := strings.TrimSpace(override); u != "" {
		return u
	}
	if u := strings.TrimSpace(s.cfg.RPCURL); u != "" {
		return u
	}
	return fetcher.DefaultRPCURL
}

func nonNilFindings(findings []analyzer.Finding) []analyzer.Finding {
	if findings == nil {
		return []analyzer.Finding{}
	}
	return findings
}

type scanOutput struct {
	Target       string                `json:"target"`
	FilesScanned int                   `json:"files_scanned"`
	Score        attest.AuditScore     `json:"score"`
	Findings     []analyzer.Finding    `json:"findings"`
	ParseErrors  []analyzer.ParseError `json:"parse_errors,omitempty"`
}

type scanSourceArgs struct {
	Filename    string `json:"filename"`
	Source      string `json:"source"`
	MinSeverity string `json:"min_severity"`
}

func (s *Server) toolScanSource(raw json.RawMessage) (any, error) {
	if s.engine == nil {
		return nil, errors.New("analyzer engine is not configured")
	}
	var args scanSourceArgs
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.Source) == "" {
		return nil, errors.New("source is required")
	}

	filename := strings.TrimSpace(args.Filename)
	if filename == "" {
		filename = "source.gno"
	}

	opts, err := s.buildOptions(args.MinSeverity, nil)
	if err != nil {
		return nil, err
	}

	res := s.engine.AnalyzeSource(filename, []byte(args.Source), opts)
	return scanOutput{
		Target:       res.Target,
		FilesScanned: res.FilesScanned,
		Score:        attest.ComputeScore(res),
		Findings:     nonNilFindings(res.Findings),
		ParseErrors:  res.ParseErrors,
	}, nil
}

type scanPathArgs struct {
	Path         string `json:"path"`
	MinSeverity  string `json:"min_severity"`
	IncludeTests *bool  `json:"include_tests"`
}

func (s *Server) toolScanPath(raw json.RawMessage) (any, error) {
	if s.engine == nil {
		return nil, errors.New("analyzer engine is not configured")
	}
	var args scanPathArgs
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
	}
	target := strings.TrimSpace(args.Path)
	if target == "" {
		return nil, errors.New("path is required")
	}

	opts, err := s.buildOptions(args.MinSeverity, args.IncludeTests)
	if err != nil {
		return nil, err
	}

	res, err := s.engine.AnalyzePath(target, opts)
	if err != nil {
		return nil, err
	}

	return scanOutput{
		Target:       res.Target,
		FilesScanned: res.FilesScanned,
		Score:        attest.ComputeScore(res),
		Findings:     nonNilFindings(res.Findings),
		ParseErrors:  res.ParseErrors,
	}, nil
}

type auditRealmArgs struct {
	RealmPath   string `json:"realm_path"`
	RPCURL      string `json:"rpc_url"`
	MinSeverity string `json:"min_severity"`
}

type auditRealmOutput struct {
	RealmPath    string                `json:"realm_path"`
	RPCURL       string                `json:"rpc_url"`
	SourceHash   string                `json:"source_hash"`
	FilesScanned int                   `json:"files_scanned"`
	Score        attest.AuditScore     `json:"score"`
	Findings     []analyzer.Finding    `json:"findings"`
	ParseErrors  []analyzer.ParseError `json:"parse_errors,omitempty"`
}

func (s *Server) toolAuditRealm(ctx context.Context, raw json.RawMessage) (any, error) {
	if s.engine == nil {
		return nil, errors.New("analyzer engine is not configured")
	}
	var args auditRealmArgs
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
	}
	realmPath := strings.TrimSpace(args.RealmPath)
	if realmPath == "" {
		return nil, errors.New("realm_path is required")
	}

	opts, err := s.buildOptions(args.MinSeverity, nil)
	if err != nil {
		return nil, err
	}

	endpoint := s.resolveRPCURL(args.RPCURL)
	fetched, err := s.fetchRealm(ctx, realmPath, endpoint)
	if err != nil {
		return nil, fmt.Errorf("fetch realm %s: %w", realmPath, err)
	}

	resolvedRealm := strings.TrimSpace(fetched.RealmPath)
	if resolvedRealm == "" {
		resolvedRealm = realmPath
	}
	resolvedRPC := strings.TrimSpace(fetched.RPCURL)
	if resolvedRPC == "" {
		resolvedRPC = endpoint
	}

	res := s.engine.AnalyzeFiles(resolvedRealm, fetched.Files, opts)
	return auditRealmOutput{
		RealmPath:    resolvedRealm,
		RPCURL:       resolvedRPC,
		SourceHash:   attest.ComputeSourceHash(fetched.Files),
		FilesScanned: res.FilesScanned,
		Score:        attest.ComputeScore(res),
		Findings:     nonNilFindings(res.Findings),
		ParseErrors:  res.ParseErrors,
	}, nil
}

type fixArgs struct {
	Filename string `json:"filename"`
	Source   string `json:"source"`
	RuleID   string `json:"rule_id"`
	Line     int    `json:"line"`
}

type fixOutput struct {
	Filename          string             `json:"filename"`
	Changed           bool               `json:"changed"`
	FixedSource       string             `json:"fixed_source"`
	Applied           []fixer.AppliedFix `json:"applied"`
	Unfixable         []string           `json:"unfixable,omitempty"`
	Diff              []fixer.DiffLine   `json:"diff"`
	BeforeScore       attest.AuditScore  `json:"before_score"`
	AfterScore        attest.AuditScore  `json:"after_score"`
	RemainingFindings []analyzer.Finding `json:"remaining_findings"`
}

func (s *Server) toolFix(raw json.RawMessage) (any, error) {
	if s.engine == nil {
		return nil, errors.New("analyzer engine is not configured")
	}
	var args fixArgs
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.Source) == "" {
		return nil, errors.New("source is required")
	}

	filename := strings.TrimSpace(args.Filename)
	if filename == "" {
		filename = "source.gno"
	}

	opts, err := s.buildOptions("", nil)
	if err != nil {
		return nil, err
	}

	beforeRes := s.engine.AnalyzeSource(filename, []byte(args.Source), opts)
	beforeScore := attest.ComputeScore(beforeRes)

	fixRes := fixer.Apply(filename, args.Source, beforeRes.Findings, args.RuleID, args.Line)

	afterRes := s.engine.AnalyzeSource(filename, []byte(fixRes.Fixed), opts)
	afterScore := attest.ComputeScore(afterRes)

	applied := fixRes.Applied
	if applied == nil {
		applied = []fixer.AppliedFix{}
	}
	diff := fixRes.Diff
	if diff == nil {
		diff = []fixer.DiffLine{}
	}

	return fixOutput{
		Filename:          filename,
		Changed:           fixRes.Changed,
		FixedSource:       fixRes.Fixed,
		Applied:           applied,
		Unfixable:         fixRes.Unfixable,
		Diff:              diff,
		BeforeScore:       beforeScore,
		AfterScore:        afterScore,
		RemainingFindings: nonNilFindings(afterRes.Findings),
	}, nil
}

type attestArgs struct {
	RealmPath    string `json:"realm_path"`
	Path         string `json:"path"`
	RPCURL       string `json:"rpc_url"`
	RegistryPath string `json:"registry_path"`
	KeyName      string `json:"key_name"`
}

type attestOutput struct {
	Attestation  attest.Attestation  `json:"attestation"`
	GnokeyCmd    string              `json:"gnokey_cmd"`
	AdenaPayload attest.AdenaPayload `json:"adena_payload"`
}

func (s *Server) toolAttest(ctx context.Context, raw json.RawMessage) (any, error) {
	if s.engine == nil {
		return nil, errors.New("analyzer engine is not configured")
	}
	var args attestArgs
	if err := decodeToolArgs(raw, &args); err != nil {
		return nil, err
	}
	realmPath := strings.TrimSpace(args.RealmPath)
	if realmPath == "" {
		return nil, errors.New("realm_path is required")
	}

	opts, err := s.buildOptions("", nil)
	if err != nil {
		return nil, err
	}

	endpoint := s.resolveRPCURL(args.RPCURL)
	registry := strings.TrimSpace(args.RegistryPath)
	if registry == "" {
		registry = attest.DefaultRegistryPath
	}

	var (
		files         map[string][]byte
		resolvedRealm string
	)

	if localPath := strings.TrimSpace(args.Path); localPath != "" {
		resolvedRealm = realmPath
		if norm, normErr := fetcher.NormalizeRealmPath(resolvedRealm); normErr == nil {
			resolvedRealm = norm
		}
		files, err = collectLocalGnoFiles(localPath, opts)
		if err != nil {
			return nil, err
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("no .gno files found in %q", localPath)
		}
	} else {
		fetched, fetchErr := s.fetchRealm(ctx, realmPath, endpoint)
		if fetchErr != nil {
			return nil, fmt.Errorf("fetch realm %s: %w", realmPath, fetchErr)
		}
		files = fetched.Files
		resolvedRealm = strings.TrimSpace(fetched.RealmPath)
		if resolvedRealm == "" {
			resolvedRealm = realmPath
		}
		if strings.TrimSpace(fetched.RPCURL) != "" {
			endpoint = fetched.RPCURL
		}
	}

	res := s.engine.AnalyzeFiles(resolvedRealm, files, opts)
	att := attest.BuildAttestation(resolvedRealm, files, res, serverVersion)
	gnokeyCmd := attest.FormatGnokeyCommand(att, registry, args.KeyName, endpoint)
	adenaPayload := attest.BuildAdenaPayload(att, registry)

	return attestOutput{
		Attestation:  att,
		GnokeyCmd:    gnokeyCmd,
		AdenaPayload: adenaPayload,
	}, nil
}

func collectLocalGnoFiles(target string, opts analyzer.Options) (map[string][]byte, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", target, err)
	}

	files := make(map[string][]byte)
	if !info.IsDir() {
		data, readErr := os.ReadFile(target)
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", target, readErr)
		}
		files[filepath.Base(target)] = data
		return files, nil
	}

	err = filepath.WalkDir(target, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" || name == "target" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".gno") {
			return nil
		}
		base := d.Name()
		if !opts.IncludeTests && (strings.HasSuffix(base, "_test.gno") || strings.HasSuffix(base, "_filetest.gno")) {
			return nil
		}
		if opts.IsExcluded != nil && opts.IsExcluded(path) {
			return nil
		}
		rel, relErr := filepath.Rel(target, path)
		if relErr != nil {
			rel = base
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return fmt.Errorf("read %s: %w", path, readErr)
		}
		files[filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", target, err)
	}
	return files, nil
}
