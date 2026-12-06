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
	"github.com/elangrr/aegis/internal/config"
	"github.com/elangrr/aegis/internal/fetcher"
)

//go:embed static/index.html
var indexHTML []byte

const (
	maxSourceRequestBytes = 2 << 20 // 2 MiB
	maxRealmRequestBytes  = 64 << 10
	defaultListenAddr     = "127.0.0.1:8080"
)

// FetchFunc fetches a Gno.land realm's .gno files from an RPC endpoint.
type FetchFunc func(ctx context.Context, realmPath, rpcURL string) (*fetcher.FetchResult, error)

type server struct {
	engine        *analyzer.Engine
	cfg           config.Config
	customFetcher FetchFunc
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

	s := &server{
		engine:        engine,
		cfg:           cfg,
		customFetcher: customFetcher,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/rules", s.handleRules)
	mux.HandleFunc("/api/scan/source", s.handleScanSource)
	mux.HandleFunc("/api/scan/realm", s.handleScanRealm)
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

	res := s.engine.AnalyzeSource(filename, []byte(req.Source), opts)
	writeJSON(w, http.StatusOK, res)
}

type scanRealmRequest struct {
	RealmPath   string `json:"realm_path"`
	RPCURL      string `json:"rpc_url"`
	MinSeverity string `json:"min_severity"`
}

type scanRealmResponse struct {
	Result *analyzer.Result  `json:"result"`
	Files  map[string]string `json:"files"`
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

	rpcURL := strings.TrimSpace(req.RPCURL)
	if rpcURL == "" {
		rpcURL = s.cfg.RPCURL
	}

	fetched, err := s.customFetcher(r.Context(), req.RealmPath, rpcURL)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("fetch realm failed: %v", err))
		return
	}

	target := fetched.RealmPath
	if target == "" {
		target = req.RealmPath
	}

	res := s.engine.AnalyzeFiles(target, fetched.Files, opts)
	filesOut := make(map[string]string, len(fetched.Files))
	for name, content := range fetched.Files {
		filesOut[name] = string(content)
	}

	writeJSON(w, http.StatusOK, scanRealmResponse{
		Result: res,
		Files:  filesOut,
	})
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
