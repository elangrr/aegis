package explorer

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/elangrr/aegis/internal/analyzer"
	"github.com/elangrr/aegis/internal/attest"
	"github.com/elangrr/aegis/internal/config"
	"github.com/elangrr/aegis/internal/fetcher"
)

// FetchFunc fetches a Gno.land realm's .gno files from an RPC endpoint.
type FetchFunc func(ctx context.Context, realmPath, rpcURL string) (*fetcher.FetchResult, error)

// RealmSummary holds a cached audit summary for the Onyx Security Explorer scoreboard.
type RealmSummary struct {
	RealmPath    string             `json:"realm_path"`
	RPCURL       string             `json:"rpc_url"`
	SourceHash   string             `json:"source_hash"`
	Score        attest.AuditScore  `json:"score"`
	FilesScanned int                `json:"files_scanned"`
	Findings     []analyzer.Finding `json:"findings"`
	Files        map[string]string  `json:"files,omitempty"`
	AuditedAt    string             `json:"audited_at"`
	Error        string             `json:"error,omitempty"`
}

// Explorer manages live Onyx realm audits and an in-memory scoreboard cache.
type Explorer struct {
	engine  *analyzer.Engine
	cfg     config.Config
	fetchFn FetchFunc

	mu    sync.RWMutex
	cache map[string]RealmSummary
}

var defaultFeaturedRealms = []string{
	"gno.land/r/g1llc3lq3zmjtjdk29dk52munrzxt5ne746cl7r8/mandate",
	"gno.land/r/sys/users",
	"gno.land/r/demo/boards",
	"gno.land/r/demo/users",
	"gno.land/r/fluxen/aegis",
}

// DefaultFeaturedRealms returns a curated list of well-known Gno.land / Onyx realms.
func DefaultFeaturedRealms() []string {
	out := make([]string, len(defaultFeaturedRealms))
	copy(out, defaultFeaturedRealms)
	return out
}

// NewExplorer creates an Explorer backed by the default Tendermint2 RPC realm fetcher.
func NewExplorer(engine *analyzer.Engine, cfg config.Config) *Explorer {
	return NewExplorerWithFetcher(engine, cfg, fetcher.FetchRealm)
}

// NewExplorerWithFetcher creates an Explorer with a custom realm fetcher (useful for testing).
func NewExplorerWithFetcher(engine *analyzer.Engine, cfg config.Config, fetchFn FetchFunc) *Explorer {
	if engine == nil {
		engine = analyzer.NewEngine(nil)
	}
	if fetchFn == nil {
		fetchFn = fetcher.FetchRealm
	}
	return &Explorer{
		engine:  engine,
		cfg:     cfg,
		fetchFn: fetchFn,
		cache:   make(map[string]RealmSummary),
	}
}

// ListSummaries returns all cached realm summaries sorted deterministically by
// score ascending (riskiest first), breaking ties by realm path ascending.
func (e *Explorer) ListSummaries() []RealmSummary {
	e.mu.RLock()
	out := make([]RealmSummary, 0, len(e.cache))
	for _, s := range e.cache {
		out = append(out, cloneSummary(s))
	}
	e.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Score.Score != out[j].Score.Score {
			return out[i].Score.Score < out[j].Score.Score
		}
		return out[i].RealmPath < out[j].RealmPath
	})
	return out
}

// GetSummary returns the cached audit summary for realmPath if present.
func (e *Explorer) GetSummary(realmPath string) (RealmSummary, bool) {
	key := strings.TrimSpace(realmPath)
	if key == "" {
		return RealmSummary{}, false
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if s, ok := e.cache[key]; ok {
		return cloneSummary(s), true
	}
	if norm, err := fetcher.NormalizeRealmPath(key); err == nil {
		if s, ok := e.cache[norm]; ok {
			return cloneSummary(s), true
		}
	}
	return RealmSummary{}, false
}

// AuditAndCache fetches a realm, analyzes its .gno files, computes deterministic
// hash and security score, stores the summary in memory, and returns it.
func (e *Explorer) AuditAndCache(ctx context.Context, realmPath, rpcURL string) (RealmSummary, error) {
	trimmedPath := strings.TrimSpace(realmPath)
	if trimmedPath == "" {
		return RealmSummary{}, errors.New("realm path must not be empty")
	}

	endpoint := strings.TrimSpace(rpcURL)
	if endpoint == "" {
		endpoint = strings.TrimSpace(e.cfg.RPCURL)
	}
	if endpoint == "" {
		endpoint = fetcher.DefaultRPCURL
	}

	fetched, err := e.fetchFn(ctx, trimmedPath, endpoint)
	if err != nil {
		return RealmSummary{}, err
	}

	target := strings.TrimSpace(fetched.RealmPath)
	if target == "" {
		if norm, normErr := fetcher.NormalizeRealmPath(trimmedPath); normErr == nil {
			target = norm
		} else {
			target = trimmedPath
		}
	}

	effectiveRPC := strings.TrimSpace(fetched.RPCURL)
	if effectiveRPC == "" {
		effectiveRPC = endpoint
	}

	opts := e.buildOptions()
	res := e.engine.AnalyzeFiles(target, fetched.Files, opts)

	filesOut := make(map[string]string, len(fetched.Files))
	for name, content := range fetched.Files {
		filesOut[name] = string(content)
	}

	findings := make([]analyzer.Finding, len(res.Findings))
	copy(findings, res.Findings)

	summary := RealmSummary{
		RealmPath:    target,
		RPCURL:       effectiveRPC,
		SourceHash:   attest.ComputeSourceHash(fetched.Files),
		Score:        attest.ComputeScore(res),
		FilesScanned: res.FilesScanned,
		Findings:     findings,
		Files:        filesOut,
		AuditedAt:    time.Now().UTC().Format(time.RFC3339),
	}

	e.mu.Lock()
	e.cache[target] = summary
	e.mu.Unlock()

	return cloneSummary(summary), nil
}

// SeedFeatured runs a best-effort concurrent scan of DefaultFeaturedRealms.
// Individual realm fetch failures are ignored so missing realms on a given RPC
// do not block the rest of the scoreboard.
func (e *Explorer) SeedFeatured(ctx context.Context, rpcURL string) {
	realms := DefaultFeaturedRealms()
	if len(realms) == 0 {
		return
	}

	const maxConcurrent = 4
	sem := make(chan struct{}, maxConcurrent)
	var wg sync.WaitGroup

	for _, realm := range realms {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(realmPath string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			_, _ = e.AuditAndCache(ctx, realmPath, rpcURL)
		}(realm)
	}

	wg.Wait()
}

func (e *Explorer) buildOptions() analyzer.Options {
	disabled := make(map[string]bool, len(e.cfg.DisabledRules))
	for _, id := range e.cfg.DisabledRules {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			disabled[strings.ToUpper(trimmed)] = true
		}
	}

	overrides := make(map[string]analyzer.Severity, len(e.cfg.SeverityOverrides))
	for k, v := range e.cfg.SeverityOverrides {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			overrides[strings.ToUpper(trimmed)] = v
		}
	}

	return analyzer.Options{
		MinSeverity:       e.cfg.MinSeverity,
		DisabledRules:     disabled,
		SeverityOverrides: overrides,
		IncludeTests:      e.cfg.IncludeTests,
		IsExcluded:        e.cfg.IsExcluded,
	}
}

func cloneSummary(s RealmSummary) RealmSummary {
	cp := s
	if s.Findings != nil {
		cp.Findings = make([]analyzer.Finding, len(s.Findings))
		copy(cp.Findings, s.Findings)
	} else {
		cp.Findings = []analyzer.Finding{}
	}
	if s.Files != nil {
		cp.Files = make(map[string]string, len(s.Files))
		for k, v := range s.Files {
			cp.Files[k] = v
		}
	}
	return cp
}
