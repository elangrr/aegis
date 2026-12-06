package web

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/elangrr/aegis/internal/analyzer"
	"github.com/elangrr/aegis/internal/attest"
	"github.com/elangrr/aegis/internal/config"
	"github.com/elangrr/aegis/internal/explorer"
	"github.com/elangrr/aegis/internal/fetcher"
)

//go:embed static/index.html
var indexHTML []byte

//go:embed static/logo.png
var logoPNG []byte

const (
	maxSourceRequestBytes = 2 << 20 // 2 MiB
	maxRealmRequestBytes  = 64 << 10
	defaultListenAddr     = "127.0.0.1:8080"
	aegisVersion          = "0.1.0"
	defaultKeyName        = "mykey"
)

// FetchFunc fetches a Gno.land realm's .gno files from an RPC endpoint.
type FetchFunc func(ctx context.Context, realmPath, rpcURL string) (*fetcher.FetchResult, error)

type server struct {
	engine        *analyzer.Engine
	cfg           config.Config
	customFetcher FetchFunc
	explorer      *explorer.Explorer
}

// NewHandler builds the HTTP handler for the local aegis web playground.
func NewHandler(engine *analyzer.Engine, cfg config.Config) http.Handler {
	return newHandler(engine, cfg, nil)
}

// NewHandlerWithFetcher builds the HTTP handler using a custom realm fetcher (useful for testing).
func NewHandlerWithFetcher(engine *analyzer.Engine, cfg config.Config, customFetcher FetchFunc) http.Handler {
	return newHandler(engine, cfg, customFetcher)
}

func newHandler(engine *analyzer.Engine, cfg config.Config, customFetcher FetchFunc) http.Handler {
	if engine == nil {
		engine = analyzer.NewEngine(nil)
	}
	if customFetcher == nil {
		customFetcher = fetcher.FetchRealm
	}

	exp := explorer.NewExplorerWithFetcher(engine, cfg, func(ctx context.Context, realmPath, rpcURL string) (*fetcher.FetchResult, error) {
		return customFetcher(ctx, realmPath, rpcURL)
	})

	s := &server{
		engine:        engine,
		cfg:           cfg,
		customFetcher: customFetcher,
		explorer:      exp,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/logo.png", s.handleLogo)
	mux.HandleFunc("/favicon.ico", s.handleLogo)
	mux.HandleFunc("/api/rules", s.handleRules)
	mux.HandleFunc("/api/scan/source", s.handleScanSource)
	mux.HandleFunc("/api/scan/files", s.handleScanFiles)
	mux.HandleFunc("/api/scan/realm", s.handleScanRealm)
	mux.HandleFunc("/api/explorer", s.handleExplorerList)
	mux.HandleFunc("/api/explorer/audit", s.handleExplorerAudit)
	mux.HandleFunc("/api/attest/payload", s.handleAttestPayload)
	return mux
}

// Serve runs the local aegis web server until ctx is cancelled.
func Serve(ctx context.Context, addr string, engine *analyzer.Engine, cfg config.Config) error {
	if strings.TrimSpace(addr) == "" {
		addr = defaultListenAddr
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           NewHandler(engine, cfg),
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
