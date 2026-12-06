package web

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/elangrr/aegis/internal/ai"
	"github.com/elangrr/aegis/internal/analyzer"
	"github.com/elangrr/aegis/internal/attest"
	"github.com/elangrr/aegis/internal/config"
	"github.com/elangrr/aegis/internal/explorer"
	"github.com/elangrr/aegis/internal/fetcher"
	"github.com/elangrr/aegis/internal/fixer"
)

//go:embed static/index.html
var indexHTML []byte

//go:embed static/logo.png
var logoPNG []byte

const (
	maxSourceRequestBytes = 2 << 20 // 2 MiB
	maxRealmRequestBytes  = 64 << 10
	maxWorkspaceScanFiles = 64
	defaultListenAddr     = "127.0.0.1:8080"
	aegisVersion          = "0.1.0"
	defaultKeyName        = "mykey"
)

// FetchFunc fetches a Gno.land realm's .gno files from an RPC endpoint.
type FetchFunc func(ctx context.Context, realmPath, rpcURL string) (*fetcher.FetchResult, error)

// AIReviewFunc runs an opt-in BYOK AI deep review for Gno source files.
type AIReviewFunc func(ctx context.Context, req ai.ReviewRequest) (*ai.ReviewResponse, error)

// Options configures optional capabilities of the aegis web handler and server.
type Options struct {
	WorkspaceDir  string
	CustomFetcher FetchFunc
	AIReviewer    AIReviewFunc
}

type server struct {
	engine        *analyzer.Engine
	cfg           config.Config
	customFetcher FetchFunc
	aiReviewer    AIReviewFunc
	explorer      *explorer.Explorer
	workspaceDir  string
}

// NewHandler builds the HTTP handler for the local aegis web playground.
func NewHandler(engine *analyzer.Engine, cfg config.Config) http.Handler {
	return NewHandlerWithOptions(engine, cfg, Options{})
}

// NewHandlerWithFetcher builds the HTTP handler using a custom realm fetcher (useful for testing).
func NewHandlerWithFetcher(engine *analyzer.Engine, cfg config.Config, customFetcher FetchFunc) http.Handler {
	return NewHandlerWithOptions(engine, cfg, Options{CustomFetcher: customFetcher})
}

// NewHandlerWithOptions builds the HTTP handler with optional workspace browsing and custom fetcher hooks.
func NewHandlerWithOptions(engine *analyzer.Engine, cfg config.Config, opts Options) http.Handler {
	if engine == nil {
		engine = analyzer.NewEngine(nil)
	}
	customFetcher := opts.CustomFetcher
	if customFetcher == nil {
		customFetcher = fetcher.FetchRealm
	}
	aiReviewer := opts.AIReviewer
	if aiReviewer == nil {
		aiReviewer = ai.Review
	}

	var workspaceRoot string
	if trimmed := strings.TrimSpace(opts.WorkspaceDir); trimmed != "" {
		if abs, err := filepath.Abs(trimmed); err == nil {
			if eval, evalErr := filepath.EvalSymlinks(abs); evalErr == nil {
				workspaceRoot = eval
			} else {
				workspaceRoot = abs
			}
		}
	}

	exp := explorer.NewExplorerWithFetcher(engine, cfg, func(ctx context.Context, realmPath, rpcURL string) (*fetcher.FetchResult, error) {
		return customFetcher(ctx, realmPath, rpcURL)
	})

	s := &server{
		engine:        engine,
		cfg:           cfg,
		customFetcher: customFetcher,
		aiReviewer:    aiReviewer,
		explorer:      exp,
		workspaceDir:  workspaceRoot,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/logo.png", s.handleLogo)
	mux.HandleFunc("/favicon.ico", s.handleLogo)
	mux.HandleFunc("/api/rules", s.handleRules)
	mux.HandleFunc("/api/scan/source", s.handleScanSource)
	mux.HandleFunc("/api/scan/files", s.handleScanFiles)
	mux.HandleFunc("/api/scan/realm", s.handleScanRealm)
	mux.HandleFunc("/api/fix", s.handleFix)
	mux.HandleFunc("/api/ai/review", s.handleAIReview)
	mux.HandleFunc("/api/workspace/list", s.handleWorkspaceList)
	mux.HandleFunc("/api/workspace/scan", s.handleWorkspaceScan)
	mux.HandleFunc("/api/explorer", s.handleExplorerList)
	mux.HandleFunc("/api/explorer/audit", s.handleExplorerAudit)
	mux.HandleFunc("/api/attest/payload", s.handleAttestPayload)
	return mux
}

// Serve runs the local aegis web server until ctx is cancelled.
func Serve(ctx context.Context, addr string, engine *analyzer.Engine, cfg config.Config) error {
	return ServeWithOptions(ctx, addr, engine, cfg, Options{})
}

// ServeWithOptions runs the local aegis web server with custom options until ctx is cancelled.
func ServeWithOptions(ctx context.Context, addr string, engine *analyzer.Engine, cfg config.Config, opts Options) error {
	if strings.TrimSpace(addr) == "" {
		addr = defaultListenAddr
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           NewHandlerWithOptions(engine, cfg, opts),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if shutdownErr := srv.Shutdown(shutdownCtx); shutdownErr != nil {
			return shutdownErr
		}
		return nil
	case serveErr := <-errCh:
		return serveErr
	}
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(indexHTML)
	}
}

func (s *server) handleLogo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(logoPNG)
	}
}

func (s *server) handleRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rules := s.engine.Rules()
	if rules == nil {
		rules = []analyzer.RuleMetadata{}
	}
	writeJSON(w, http.StatusOK, rules)
}

type scanSourceRequest struct {
	Filename    string `json:"filename"`
	Source      string `json:"source"`
	MinSeverity string `json:"min_severity"`
}

type scanSourceResponse struct {
	*analyzer.Result
	Score        attest.AuditScore   `json:"score"`
	SourceHash   string              `json:"source_hash"`
	Attestation  attest.Attestation  `json:"attestation"`
	GnokeyCmd    string              `json:"gnokey_cmd"`
	AdenaPayload attest.AdenaPayload `json:"adena_payload"`
}

func (s *server) handleScanSource(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req scanSourceRequest
	if err := decodeJSONBody(w, r, maxSourceRequestBytes, &req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body exceeds 2MB limit")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	opts, err := s.buildOptions(req.MinSeverity)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	filename := strings.TrimSpace(req.Filename)
	if filename == "" {
		filename = "realm.gno"
	}

	srcBytes := []byte(req.Source)
	res := s.engine.AnalyzeSource(filename, srcBytes, opts)
	files := map[string][]byte{filename: srcBytes}

	att := attest.BuildAttestation(filename, files, res, aegisVersion)
	rpcURL := s.effectiveRPCURL("")
	gnokeyCmd := attest.FormatGnokeyCommand(att, attest.DefaultRegistryPath, defaultKeyName, rpcURL)
	adenaPayload := attest.BuildAdenaPayload(att, attest.DefaultRegistryPath)

	writeJSON(w, http.StatusOK, scanSourceResponse{
		Result:       res,
		Score:        att.Score,
		SourceHash:   att.SourceHash,
		Attestation:  att,
		GnokeyCmd:    gnokeyCmd,
		AdenaPayload: adenaPayload,
	})
}

type scanFilesRequest struct {
	Target      string            `json:"target"`
	Files       map[string]string `json:"files"`
	MinSeverity string            `json:"min_severity"`
}

func (s *server) handleScanFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req scanFilesRequest
	if err := decodeJSONBody(w, r, maxSourceRequestBytes*2, &req); err != nil {
		status := http.StatusBadRequest
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			status = http.StatusRequestEntityTooLarge
		}
		writeError(w, status, err.Error())
		return
	}

	if len(req.Files) == 0 {
		writeError(w, http.StatusBadRequest, "files must not be empty")
		return
	}

	opts, err := s.buildOptions(req.MinSeverity)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	target := strings.TrimSpace(req.Target)
	if target == "" {
		target = "local-realm"
	}

	rawFiles := make(map[string][]byte, len(req.Files))
	outFiles := make(map[string]string, len(req.Files))
	for name, content := range req.Files {
		clean := strings.TrimSpace(name)
		if clean == "" || !strings.HasSuffix(clean, ".gno") {
			continue
		}
		rawFiles[clean] = []byte(content)
		outFiles[clean] = content
	}
	if len(rawFiles) == 0 {
		writeError(w, http.StatusBadRequest, "no .gno files provided")
		return
	}

	res := s.engine.AnalyzeFiles(target, rawFiles, opts)
	att := attest.BuildAttestation(target, rawFiles, res, aegisVersion)
	rpcURL := s.effectiveRPCURL("")
	writeJSON(w, http.StatusOK, scanRealmResponse{
		Result:       res,
		Files:        outFiles,
		Score:        att.Score,
		SourceHash:   att.SourceHash,
		Attestation:  att,
		GnokeyCmd:    attest.FormatGnokeyCommand(att, attest.DefaultRegistryPath, defaultKeyName, rpcURL),
		AdenaPayload: attest.BuildAdenaPayload(att, attest.DefaultRegistryPath),
	})
}

type scanRealmRequest struct {
	RealmPath   string `json:"realm_path"`
	RPCURL      string `json:"rpc_url"`
	MinSeverity string `json:"min_severity"`
}

type scanRealmResponse struct {
	Result       *analyzer.Result    `json:"result"`
	Files        map[string]string   `json:"files"`
	Score        attest.AuditScore   `json:"score"`
	SourceHash   string              `json:"source_hash"`
	Attestation  attest.Attestation  `json:"attestation"`
	GnokeyCmd    string              `json:"gnokey_cmd"`
	AdenaPayload attest.AdenaPayload `json:"adena_payload"`
}

func (s *server) handleScanRealm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req scanRealmRequest
	if err := decodeJSONBody(w, r, maxRealmRequestBytes, &req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if strings.TrimSpace(req.RealmPath) == "" {
		writeError(w, http.StatusBadRequest, "realm_path is required")
		return
	}

	opts, err := s.buildOptions(req.MinSeverity)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	rpcURL := s.effectiveRPCURL(req.RPCURL)

	fetched, err := s.customFetcher(r.Context(), req.RealmPath, rpcURL)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("fetch realm failed: %v", err))
		return
	}

	target := fetched.RealmPath
	if target == "" {
		target = req.RealmPath
	}

	effectiveRPC := strings.TrimSpace(fetched.RPCURL)
	if effectiveRPC == "" {
		effectiveRPC = rpcURL
	}

	res := s.engine.AnalyzeFiles(target, fetched.Files, opts)
	filesOut := make(map[string]string, len(fetched.Files))
	for name, content := range fetched.Files {
		filesOut[name] = string(content)
	}

	att := attest.BuildAttestation(target, fetched.Files, res, aegisVersion)
	gnokeyCmd := attest.FormatGnokeyCommand(att, attest.DefaultRegistryPath, defaultKeyName, effectiveRPC)
	adenaPayload := attest.BuildAdenaPayload(att, attest.DefaultRegistryPath)

	writeJSON(w, http.StatusOK, scanRealmResponse{
		Result:       res,
		Files:        filesOut,
		Score:        att.Score,
		SourceHash:   att.SourceHash,
		Attestation:  att,
		GnokeyCmd:    gnokeyCmd,
		AdenaPayload: adenaPayload,
	})
}

type explorerListResponse struct {
	Realms       []explorer.RealmSummary `json:"realms"`
	Featured     []string                `json:"featured"`
	RPCURL       string                  `json:"rpc_url"`
	RegistryPath string                  `json:"registry_path"`
}

func (s *server) handleExplorerList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	realms := s.explorer.ListSummaries()
	if realms == nil {
		realms = []explorer.RealmSummary{}
	}
	featured := explorer.DefaultFeaturedRealms()
	if featured == nil {
		featured = []string{}
	}

	writeJSON(w, http.StatusOK, explorerListResponse{
		Realms:       realms,
		Featured:     featured,
		RPCURL:       s.effectiveRPCURL(""),
		RegistryPath: attest.DefaultRegistryPath,
	})
}

type explorerAuditRequest struct {
	RealmPath string `json:"realm_path"`
	RPCURL    string `json:"rpc_url"`
}

type explorerAuditResponse struct {
	explorer.RealmSummary
	Attestation  attest.Attestation  `json:"attestation"`
	GnokeyCmd    string              `json:"gnokey_cmd"`
	AdenaPayload attest.AdenaPayload `json:"adena_payload"`
}

func (s *server) handleExplorerAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req explorerAuditRequest
	if err := decodeJSONBody(w, r, maxRealmRequestBytes, &req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if strings.TrimSpace(req.RealmPath) == "" {
		writeError(w, http.StatusBadRequest, "realm_path is required")
		return
	}

	rpcURL := s.effectiveRPCURL(req.RPCURL)
	summary, err := s.explorer.AuditAndCache(r.Context(), req.RealmPath, rpcURL)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("audit realm failed: %v", err))
		return
	}

	filesBytes := make(map[string][]byte, len(summary.Files))
	for name, content := range summary.Files {
		filesBytes[name] = []byte(content)
	}
	res := &analyzer.Result{
		Target:       summary.RealmPath,
		FilesScanned: summary.FilesScanned,
		Findings:     summary.Findings,
	}

	att := attest.BuildAttestation(summary.RealmPath, filesBytes, res, aegisVersion)
	att.SourceHash = summary.SourceHash
	att.Score = summary.Score

	effectiveRPC := summary.RPCURL
	if effectiveRPC == "" {
		effectiveRPC = rpcURL
	}
	gnokeyCmd := attest.FormatGnokeyCommand(att, attest.DefaultRegistryPath, defaultKeyName, effectiveRPC)
	adenaPayload := attest.BuildAdenaPayload(att, attest.DefaultRegistryPath)

	writeJSON(w, http.StatusOK, explorerAuditResponse{
		RealmSummary: summary,
		Attestation:  att,
		GnokeyCmd:    gnokeyCmd,
		AdenaPayload: adenaPayload,
	})
}

type attestPayloadRequest struct {
	RealmPath    string            `json:"realm_path"`
	Files        map[string]string `json:"files"`
	RegistryPath string            `json:"registry_path"`
	RPCURL       string            `json:"rpc_url"`
	MinSeverity  string            `json:"min_severity"`
}

type attestPayloadResponse struct {
	Attestation  attest.Attestation  `json:"attestation"`
	GnokeyCmd    string              `json:"gnokey_cmd"`
	AdenaPayload attest.AdenaPayload `json:"adena_payload"`
}

func (s *server) handleAttestPayload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req attestPayloadRequest
	if err := decodeJSONBody(w, r, maxSourceRequestBytes, &req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body exceeds 2MB limit")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	realmPath := strings.TrimSpace(req.RealmPath)
	if realmPath == "" {
		writeError(w, http.StatusBadRequest, "realm_path is required")
		return
	}
	if len(req.Files) == 0 {
		writeError(w, http.StatusBadRequest, "files must not be empty")
		return
	}

	opts, err := s.buildOptions(req.MinSeverity)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	filesBytes := make(map[string][]byte, len(req.Files))
	for name, content := range req.Files {
		filesBytes[name] = []byte(content)
	}

	res := s.engine.AnalyzeFiles(realmPath, filesBytes, opts)

	registryPath := strings.TrimSpace(req.RegistryPath)
	if registryPath == "" {
		registryPath = attest.DefaultRegistryPath
	}
	rpcURL := s.effectiveRPCURL(req.RPCURL)

	att := attest.BuildAttestation(realmPath, filesBytes, res, aegisVersion)
	gnokeyCmd := attest.FormatGnokeyCommand(att, registryPath, defaultKeyName, rpcURL)
	adenaPayload := attest.BuildAdenaPayload(att, registryPath)

	writeJSON(w, http.StatusOK, attestPayloadResponse{
		Attestation:  att,
		GnokeyCmd:    gnokeyCmd,
		AdenaPayload: adenaPayload,
	})
}

type fixRequest struct {
	Filename    string `json:"filename"`
	Source      string `json:"source"`
	RuleID      string `json:"rule_id"`
	Line        int    `json:"line"`
	MinSeverity string `json:"min_severity"`
}

type fixResponse struct {
	Original     string              `json:"original"`
	Fixed        string              `json:"fixed"`
	Changed      bool                `json:"changed"`
	Applied      []fixer.AppliedFix  `json:"applied"`
	Unfixable    []string            `json:"unfixable,omitempty"`
	Diff         []fixer.DiffLine    `json:"diff"`
	Result       *analyzer.Result    `json:"result"`
	Score        attest.AuditScore   `json:"score"`
	SourceHash   string              `json:"source_hash"`
	Attestation  attest.Attestation  `json:"attestation"`
	GnokeyCmd    string              `json:"gnokey_cmd"`
	AdenaPayload attest.AdenaPayload `json:"adena_payload"`
}

func (s *server) handleFix(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req fixRequest
	if err := decodeJSONBody(w, r, maxSourceRequestBytes, &req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body exceeds 2MB limit")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	opts, err := s.buildOptions(req.MinSeverity)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	filename := strings.TrimSpace(req.Filename)
	if filename == "" {
		filename = "realm.gno"
	}

	beforeRes := s.engine.AnalyzeSource(filename, []byte(req.Source), opts)
	fixRes := fixer.Apply(filename, req.Source, beforeRes.Findings, strings.TrimSpace(req.RuleID), req.Line)
	if fixRes.Applied == nil {
		fixRes.Applied = []fixer.AppliedFix{}
	}
	if fixRes.Diff == nil {
		fixRes.Diff = []fixer.DiffLine{}
	}

	fixedBytes := []byte(fixRes.Fixed)
	afterRes := s.engine.AnalyzeSource(filename, fixedBytes, opts)
	files := map[string][]byte{filename: fixedBytes}

	att := attest.BuildAttestation(filename, files, afterRes, aegisVersion)
	rpcURL := s.effectiveRPCURL("")
	gnokeyCmd := attest.FormatGnokeyCommand(att, attest.DefaultRegistryPath, defaultKeyName, rpcURL)
	adenaPayload := attest.BuildAdenaPayload(att, attest.DefaultRegistryPath)

	writeJSON(w, http.StatusOK, fixResponse{
		Original:     fixRes.Original,
		Fixed:        fixRes.Fixed,
		Changed:      fixRes.Changed,
		Applied:      fixRes.Applied,
		Unfixable:    fixRes.Unfixable,
		Diff:         fixRes.Diff,
		Result:       afterRes,
		Score:        att.Score,
		SourceHash:   att.SourceHash,
		Attestation:  att,
		GnokeyCmd:    gnokeyCmd,
		AdenaPayload: adenaPayload,
	})
}

var (
	errWorkspaceEscape   = errors.New("path escapes workspace")
	errWorkspaceNotFound = errors.New("path not found")
)

type workspaceEntry struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	IsDir    bool   `json:"is_dir"`
	GnoCount int    `json:"gno_count"`
}

type workspaceListResponse struct {
	Enabled bool             `json:"enabled"`
	Root    string           `json:"root"`
	Current string           `json:"current"`
	Parent  string           `json:"parent"`
	Entries []workspaceEntry `json:"entries"`
}

func (s *server) handleWorkspaceList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if s.workspaceDir == "" {
		writeJSON(w, http.StatusOK, workspaceListResponse{
			Enabled: false,
			Root:    "",
			Current: "",
			Parent:  "",
			Entries: []workspaceEntry{},
		})
		return
	}

	resolved, current, err := s.resolveWorkspacePath(r.URL.Query().Get("path"))
	if err != nil {
		if errors.Is(err, errWorkspaceNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	info, err := os.Stat(resolved)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("stat path: %v", err))
		return
	}
	if !info.IsDir() {
		writeError(w, http.StatusBadRequest, "path is not a directory")
		return
	}

	dirEntries, err := os.ReadDir(resolved)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("read directory: %v", err))
		return
	}

	entries := make([]workspaceEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		name := de.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}

		entryAbs := filepath.Join(resolved, name)
		evalAbs, evalErr := filepath.EvalSymlinks(entryAbs)
		if evalErr != nil || !isWithinRoot(s.workspaceDir, evalAbs) {
			continue
		}

		entryInfo, statErr := os.Stat(evalAbs)
		if statErr != nil {
			continue
		}

		entryRel := name
		if current != "" {
			entryRel = path.Join(current, name)
		}

		if entryInfo.IsDir() {
			if isSkippedWorkspaceDir(name) {
				continue
			}
			entries = append(entries, workspaceEntry{
				Name:     name,
				Path:     entryRel,
				IsDir:    true,
				GnoCount: countDirectGnoFiles(evalAbs),
			})
			continue
		}

		if strings.HasSuffix(name, ".gno") {
			entries = append(entries, workspaceEntry{
				Name:     name,
				Path:     entryRel,
				IsDir:    false,
				GnoCount: 0,
			})
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		li, lj := strings.ToLower(entries[i].Name), strings.ToLower(entries[j].Name)
		if li != lj {
			return li < lj
		}
		return entries[i].Name < entries[j].Name
	})

	parent := ""
	if current != "" {
		if p := path.Dir(current); p != "." && p != "/" {
			parent = p
		}
	}

	writeJSON(w, http.StatusOK, workspaceListResponse{
		Enabled: true,
		Root:    s.workspaceDir,
		Current: current,
		Parent:  parent,
		Entries: entries,
	})
}

type workspaceScanRequest struct {
	Path        string `json:"path"`
	MinSeverity string `json:"min_severity"`
}

func (s *server) handleWorkspaceScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if s.workspaceDir == "" {
		writeError(w, http.StatusForbidden, "workspace scanning is disabled; start aegis serve with -workspace <dir>")
		return
	}

	var req workspaceScanRequest
	if err := decodeJSONBody(w, r, maxRealmRequestBytes, &req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	opts, err := s.buildOptions(req.MinSeverity)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	resolved, current, err := s.resolveWorkspacePath(req.Path)
	if err != nil {
		if errors.Is(err, errWorkspaceNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	info, err := os.Stat(resolved)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("stat path: %v", err))
		return
	}

	rawFiles := make(map[string][]byte)
	outFiles := make(map[string]string)

	if !info.IsDir() {
		if !strings.HasSuffix(info.Name(), ".gno") {
			writeError(w, http.StatusBadRequest, "target file must have a .gno extension")
			return
		}
		data, readErr := os.ReadFile(resolved)
		if readErr != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("read file: %v", readErr))
			return
		}
		name := filepath.Base(resolved)
		rawFiles[name] = data
		outFiles[name] = string(data)
	} else {
		walkErr := filepath.WalkDir(resolved, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if p != resolved && isSkippedWorkspaceDir(d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			base := d.Name()
			if !strings.HasSuffix(base, ".gno") {
				return nil
			}
			if !opts.IncludeTests && (strings.HasSuffix(base, "_test.gno") || strings.HasSuffix(base, "_filetest.gno")) {
				return nil
			}
			evalAbs, evalErr := filepath.EvalSymlinks(p)
			if evalErr != nil || !isWithinRoot(s.workspaceDir, evalAbs) {
				return nil
			}
			rel, relErr := filepath.Rel(resolved, p)
			if relErr != nil {
				rel = base
			}
			relSlash := filepath.ToSlash(rel)
			if opts.IsExcluded != nil && opts.IsExcluded(relSlash) {
				return nil
			}
			if len(rawFiles) >= maxWorkspaceScanFiles {
				return fs.SkipAll
			}
			data, readErr := os.ReadFile(evalAbs)
			if readErr != nil {
				return nil
			}
			rawFiles[relSlash] = data
			outFiles[relSlash] = string(data)
			return nil
		})
		if walkErr != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("walk workspace: %v", walkErr))
			return
		}
	}

	if len(rawFiles) == 0 {
		writeError(w, http.StatusBadRequest, "no .gno files found in target path")
		return
	}

	target := current
	if target == "" {
		target = filepath.Base(s.workspaceDir)
	}

	res := s.engine.AnalyzeFiles(target, rawFiles, opts)
	att := attest.BuildAttestation(target, rawFiles, res, aegisVersion)
	rpcURL := s.effectiveRPCURL("")
	writeJSON(w, http.StatusOK, scanRealmResponse{
		Result:       res,
		Files:        outFiles,
		Score:        att.Score,
		SourceHash:   att.SourceHash,
		Attestation:  att,
		GnokeyCmd:    attest.FormatGnokeyCommand(att, attest.DefaultRegistryPath, defaultKeyName, rpcURL),
		AdenaPayload: attest.BuildAdenaPayload(att, attest.DefaultRegistryPath),
	})
}

func (s *server) resolveWorkspacePath(rawRel string) (string, string, error) {
	if s.workspaceDir == "" {
		return "", "", errWorkspaceEscape
	}
	if strings.ContainsRune(rawRel, 0) {
		return "", "", errWorkspaceEscape
	}

	trimmed := strings.TrimSpace(rawRel)
	if trimmed == "" || trimmed == "." {
		return s.workspaceDir, "", nil
	}
	if filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") {
		return "", "", errWorkspaceEscape
	}

	cleaned := filepath.Clean(trimmed)
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", "", errWorkspaceEscape
	}

	joined := filepath.Join(s.workspaceDir, cleaned)
	if !isWithinRoot(s.workspaceDir, joined) {
		return "", "", errWorkspaceEscape
	}

	resolved, err := filepath.EvalSymlinks(joined)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", "", errWorkspaceNotFound
		}
		return "", "", errWorkspaceEscape
	}

	if !isWithinRoot(s.workspaceDir, resolved) {
		return "", "", errWorkspaceEscape
	}

	rel, err := filepath.Rel(s.workspaceDir, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", "", errWorkspaceEscape
	}
	if rel == "." {
		return resolved, "", nil
	}
	return resolved, filepath.ToSlash(rel), nil
}

func isWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func isSkippedWorkspaceDir(name string) bool {
	return strings.HasPrefix(name, ".") || name == "node_modules" || name == "target" || name == "vendor"
}

func countDirectGnoFiles(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	count := 0
	for _, de := range entries {
		if !de.IsDir() && strings.HasSuffix(de.Name(), ".gno") {
			count++
		}
	}
	return count
}

func (s *server) effectiveRPCURL(override string) string {
	if u := strings.TrimSpace(override); u != "" {
		return u
	}
	if u := strings.TrimSpace(s.cfg.RPCURL); u != "" {
		return u
	}
	return fetcher.DefaultRPCURL
}

func (s *server) buildOptions(minSeverityOverride string) (analyzer.Options, error) {
	disabled := make(map[string]bool, len(s.cfg.DisabledRules))
	for _, id := range s.cfg.DisabledRules {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			disabled[strings.ToUpper(trimmed)] = true
		}
	}

	overrides := make(map[string]analyzer.Severity, len(s.cfg.SeverityOverrides))
	for k, v := range s.cfg.SeverityOverrides {
		overrides[strings.ToUpper(strings.TrimSpace(k))] = v
	}

	minSev := s.cfg.MinSeverity
	if strings.TrimSpace(minSeverityOverride) != "" {
		parsed, ok := analyzer.ParseSeverity(minSeverityOverride)
		if !ok {
			return analyzer.Options{}, fmt.Errorf("invalid min_severity %q", minSeverityOverride)
		}
		minSev = parsed
	}

	return analyzer.Options{
		MinSeverity:       minSev,
		DisabledRules:     disabled,
		SeverityOverrides: overrides,
		IncludeTests:      s.cfg.IncludeTests,
		IsExcluded:        s.cfg.IsExcluded,
	}, nil
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("invalid JSON body: unexpected trailing data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

type aiReviewRequest struct {
	Provider       string             `json:"provider"`
	Model          string             `json:"model"`
	BaseURL        string             `json:"base_url"`
	Files          map[string]string  `json:"files"`
	StaticFindings []analyzer.Finding `json:"static_findings"`
}

func parseAIProvider(raw string) (ai.Provider, bool) {
	switch ai.Provider(strings.ToLower(strings.TrimSpace(raw))) {
	case ai.ProviderOpenAI:
		return ai.ProviderOpenAI, true
	case ai.ProviderAnthropic:
		return ai.ProviderAnthropic, true
	case ai.ProviderGemini:
		return ai.ProviderGemini, true
	case ai.ProviderOllama:
		return ai.ProviderOllama, true
	default:
		return "", false
	}
}

func (s *server) handleAIReview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req aiReviewRequest
	if err := decodeJSONBody(w, r, maxSourceRequestBytes*2, &req); err != nil {
		status := http.StatusBadRequest
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			status = http.StatusRequestEntityTooLarge
		}
		writeError(w, status, err.Error())
		return
	}

	provider, ok := parseAIProvider(req.Provider)
	if !ok {
		writeError(w, http.StatusBadRequest, "provider must be one of: openai, anthropic, gemini, ollama")
		return
	}
	if len(req.Files) == 0 {
		writeError(w, http.StatusBadRequest, "files must not be empty")
		return
	}

	// Read BYOK credential strictly from header; never log, persist, or echo it.
	apiKey := strings.TrimSpace(r.Header.Get("X-Aegis-AI-Key"))
	baseURL := strings.TrimSpace(req.BaseURL)
	if provider != ai.ProviderOllama && baseURL == "" && apiKey == "" {
		writeError(w, http.StatusBadRequest, "X-Aegis-AI-Key header is required for this provider")
		return
	}

	resp, err := s.aiReviewer(r.Context(), ai.ReviewRequest{
		Provider:       provider,
		Model:          strings.TrimSpace(req.Model),
		BaseURL:        baseURL,
		APIKey:         apiKey,
		Files:          req.Files,
		StaticFindings: req.StaticFindings,
	})
	if err != nil {
		msg := err.Error()
		if apiKey != "" {
			msg = strings.ReplaceAll(msg, apiKey, "[REDACTED]")
		}
		writeError(w, http.StatusBadGateway, fmt.Sprintf("ai review failed: %s", msg))
		return
	}

	if resp == nil {
		resp = &ai.ReviewResponse{
			Provider: provider,
			Model:    strings.TrimSpace(req.Model),
			Findings: []ai.Finding{},
		}
	}
	if resp.Findings == nil {
		resp.Findings = []ai.Finding{}
	}
	writeJSON(w, http.StatusOK, resp)
}
