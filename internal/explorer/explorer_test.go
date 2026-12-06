package explorer

import (
	"context"
	"errors"
	"go/ast"
	"sync"
	"testing"
	"time"

	"github.com/elangrr/aegis/internal/analyzer"
	"github.com/elangrr/aegis/internal/attest"
	"github.com/elangrr/aegis/internal/config"
	"github.com/elangrr/aegis/internal/fetcher"
)

type testRule struct {
	meta analyzer.RuleMetadata
}

func (r testRule) Meta() analyzer.RuleMetadata { return r.meta }

func (r testRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	var out []analyzer.Finding
	ast.Inspect(ctx.AST, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if ok && fn.Name != nil && fn.Name.Name == "Unsafe" {
			out = append(out, ctx.NewFinding(r.meta, fn, "unsafe function detected"))
		}
		return true
	})
	return out
}

func newTestEngine() *analyzer.Engine {
	return analyzer.NewEngine([]analyzer.Rule{
		testRule{
			meta: analyzer.RuleMetadata{
				ID:          "AEG901",
				Title:       "Avoid Unsafe",
				Category:    "security",
				Severity:    analyzer.SeverityCritical,
				Description: "Flags Unsafe functions.",
				Suggestion:  "Guard or remove Unsafe.",
			},
		},
	})
}

func TestDefaultFeaturedRealms(t *testing.T) {
	realms := DefaultFeaturedRealms()
	if len(realms) < 3 {
		t.Fatalf("expected at least 3 featured realms, got %d", len(realms))
	}

	origFirst := realms[0]
	realms[0] = "mutated"
	again := DefaultFeaturedRealms()
	if again[0] != origFirst {
		t.Fatalf("DefaultFeaturedRealms returned shared backing slice: got %q, want %q", again[0], origFirst)
	}
}

func TestAuditAndCache_GetAndList(t *testing.T) {
	filesByRealm := map[string]map[string][]byte{
		"gno.land/r/demo/beta": {
			"beta.gno": []byte("package beta\n\nfunc Safe() {}\n"),
		},
		"gno.land/r/demo/alpha": {
			"alpha.gno": []byte("package alpha\n\nfunc Unsafe() {}\n"),
		},
	}

	fetchFn := func(_ context.Context, realmPath, rpcURL string) (*fetcher.FetchResult, error) {
		norm, err := fetcher.NormalizeRealmPath(realmPath)
		if err != nil {
			return nil, err
		}
		files, ok := filesByRealm[norm]
		if !ok {
			return nil, errors.New("realm not found")
		}
		return &fetcher.FetchResult{
			RealmPath: norm,
			RPCURL:    rpcURL,
			Files:     files,
		}, nil
	}

	exp := NewExplorerWithFetcher(newTestEngine(), config.Default(), fetchFn)

	if _, err := exp.AuditAndCache(context.Background(), "", ""); err == nil {
		t.Fatal("expected error for empty realm path")
	}

	beta, err := exp.AuditAndCache(context.Background(), "gno.land/r/demo/beta", "https://rpc.onyx.gno.land:443")
	if err != nil {
		t.Fatalf("AuditAndCache(beta) error = %v", err)
	}
	if beta.RealmPath != "gno.land/r/demo/beta" {
		t.Fatalf("RealmPath = %q, want gno.land/r/demo/beta", beta.RealmPath)
	}
	if beta.FilesScanned != 1 || len(beta.Findings) != 0 {
		t.Fatalf("unexpected beta scan result: files=%d findings=%d", beta.FilesScanned, len(beta.Findings))
	}
	if beta.Files["beta.gno"] != "package beta\n\nfunc Safe() {}\n" {
		t.Fatalf("unexpected beta.gno content: %q", beta.Files["beta.gno"])
	}
	if _, err := time.Parse(time.RFC3339, beta.AuditedAt); err != nil {
		t.Fatalf("AuditedAt %q is not valid RFC3339: %v", beta.AuditedAt, err)
	}
	wantHash := attest.ComputeSourceHash(filesByRealm["gno.land/r/demo/beta"])
	if beta.SourceHash != wantHash {
		t.Fatalf("SourceHash = %q, want %q", beta.SourceHash, wantHash)
	}

	alpha, err := exp.AuditAndCache(context.Background(), "r/demo/alpha", "")
	if err != nil {
		t.Fatalf("AuditAndCache(alpha) error = %v", err)
	}
	if alpha.RealmPath != "gno.land/r/demo/alpha" {
		t.Fatalf("alpha RealmPath = %q, want gno.land/r/demo/alpha", alpha.RealmPath)
	}
	if len(alpha.Findings) != 1 || alpha.Findings[0].RuleID != "AEG901" {
		t.Fatalf("expected 1 AEG901 finding for alpha, got %+v", alpha.Findings)
	}

	// Missing realm should fail and not enter cache.
	if _, err := exp.AuditAndCache(context.Background(), "gno.land/r/demo/missing", ""); err == nil {
		t.Fatal("expected error for missing realm")
	}
	if _, ok := exp.GetSummary("gno.land/r/demo/missing"); ok {
		t.Fatal("missing realm should not be cached")
	}

	// GetSummary supports both canonical and shorthand paths and returns isolated copies.
	got, ok := exp.GetSummary("r/demo/alpha")
	if !ok {
		t.Fatal("GetSummary(r/demo/alpha) returned false")
	}
	got.Files["alpha.gno"] = "tampered"
	got2, _ := exp.GetSummary("gno.land/r/demo/alpha")
	if got2.Files["alpha.gno"] == "tampered" {
		t.Fatal("GetSummary did not isolate cached Files map")
	}

	// ListSummaries sorts by score ascending (riskiest first), then realm path ascending.
	list := exp.ListSummaries()
	if len(list) != 2 {
		t.Fatalf("len(ListSummaries) = %d, want 2", len(list))
	}
	if list[0].Score.Score > list[1].Score.Score {
		t.Fatalf("ListSummaries not sorted by score ascending: %d > %d", list[0].Score.Score, list[1].Score.Score)
	}
	if list[0].Score.Score == list[1].Score.Score && list[0].RealmPath > list[1].RealmPath {
		t.Fatalf("ListSummaries tie-break not sorted by realm path: %q > %q", list[0].RealmPath, list[1].RealmPath)
	}
}

func TestListSummaries_DeterministicScoreSorting(t *testing.T) {
	exp := NewExplorerWithFetcher(newTestEngine(), config.Default(), nil)
	exp.mu.Lock()
	exp.cache["gno.land/r/demo/z"] = RealmSummary{RealmPath: "gno.land/r/demo/z", Score: attest.AuditScore{Score: 80, Grade: "B"}}
	exp.cache["gno.land/r/demo/a"] = RealmSummary{RealmPath: "gno.land/r/demo/a", Score: attest.AuditScore{Score: 80, Grade: "B"}}
	exp.cache["gno.land/r/demo/risky"] = RealmSummary{RealmPath: "gno.land/r/demo/risky", Score: attest.AuditScore{Score: 25, Grade: "F"}}
	exp.mu.Unlock()

	list := exp.ListSummaries()
	if len(list) != 3 {
		t.Fatalf("len = %d, want 3", len(list))
	}
	wantOrder := []string{"gno.land/r/demo/risky", "gno.land/r/demo/a", "gno.land/r/demo/z"}
	for i, want := range wantOrder {
		if list[i].RealmPath != want {
			t.Fatalf("list[%d] = %q, want %q", i, list[i].RealmPath, want)
		}
	}
}

func TestSeedFeatured_BestEffortConcurrent(t *testing.T) {
	featured := DefaultFeaturedRealms()
	var (
		mu      sync.Mutex
		visited = make(map[string]int)
	)

	fetchFn := func(_ context.Context, realmPath, rpcURL string) (*fetcher.FetchResult, error) {
		mu.Lock()
		visited[realmPath]++
		mu.Unlock()

		// Simulate one realm absent on the target RPC.
		if realmPath == featured[0] {
			return nil, errors.New("not deployed on this RPC")
		}
		return &fetcher.FetchResult{
			RealmPath: realmPath,
			RPCURL:    rpcURL,
			Files: map[string][]byte{
				"main.gno": []byte("package main\n\nfunc Render(path string) string { return path }\n"),
			},
		}, nil
	}

	exp := NewExplorerWithFetcher(newTestEngine(), config.Default(), fetchFn)
	exp.SeedFeatured(context.Background(), "https://rpc.onyx.gno.land:443")

	summaries := exp.ListSummaries()
	if len(summaries) != len(featured)-1 {
		t.Fatalf("cached %d featured realms, want %d", len(summaries), len(featured)-1)
	}
	if _, ok := exp.GetSummary(featured[0]); ok {
		t.Fatalf("failed featured realm %q should not be cached", featured[0])
	}
	for _, r := range featured[1:] {
		if _, ok := exp.GetSummary(r); !ok {
			t.Fatalf("expected featured realm %q to be cached", r)
		}
	}
}
