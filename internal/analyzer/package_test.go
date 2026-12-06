package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func parseTestFile(t *testing.T, path, src string) *FileContext {
	t.Helper()
	ctx, err := ParseSource(path, []byte(src))
	if err != nil {
		t.Fatalf("ParseSource(%s) failed: %v", path, err)
	}
	return ctx
}

func TestBuildPackageContext_TransitiveCallGraphAndRealmPropagation(t *testing.T) {
	storeFile := parseTestFile(t, "myrealm/store.gno", `package vault

var (
	balances map[string]int64
	total    int64
	_        int
)

type ledger struct{}

func (l *ledger) MethodShouldNotBeInFunctions() {
	total++
}

func setBalance(k string, v int64) {
	balances[k] = v
}

func clearBalance(k string) {
	delete(balances, k)
}

func bumpTotal() {
	total++
}

func localShadowOnly() {
	total := int64(0)
	total++
	_ = total
}
`)

	authFile := parseTestFile(t, "myrealm/auth.gno", `package vault

import "chain/runtime"

func requireUserCall(cur realm) {
	_ = runtime.PreviousRealm().Address()
}

func guardCaller(cur realm) {
	requireUserCall(cur)
}

func callerCompare(caller, admin string) {
	if caller != admin {
		panic("denied")
	}
}
`)

	extFile := parseTestFile(t, "myrealm/ext.gno", `package vault

import (
	"chain/banker"
	"gno.land/p/demo/ufmt"
	"gno.land/r/demo/notifier"
)

func payout(to string, amt int64) {
	banker.SendCoins("realm", to, amt)
}

func triggerPayout(to string, amt int64) {
	payout(to, amt)
}

func notify(msg string) {
	notifier.Ping(msg)
}

func formatOnly(x string) string {
	return ufmt.Sprintf("%s", x)
}
`)

	realmFile := parseTestFile(t, "myrealm/realm.gno", `package vault

func Render(path string) string {
	return "ok"
}

func Withdraw(cur realm, to string, amt int64) {
	guardCaller(cur)
	triggerPayout(to, amt)
	setBalance(to, 0)
}

func cycleA() {
	cycleB()
}

func cycleB() {
	cycleA()
}
`)

	if storeFile.IsRealm {
		t.Fatalf("expected store.gno IsRealm=false before BuildPackageContext")
	}
	if !realmFile.IsRealm {
		t.Fatalf("expected realm.gno IsRealm=true before BuildPackageContext")
	}

	pkg := BuildPackageContext("myrealm", []*FileContext{storeFile, authFile, extFile, realmFile})

	// All files should be marked IsRealm=true and linked to pkg.
	for _, f := range []*FileContext{storeFile, authFile, extFile, realmFile} {
		if !f.IsRealm {
			t.Errorf("expected %s to have IsRealm=true after BuildPackageContext", f.Path)
		}
		if f.Package != pkg {
			t.Errorf("expected %s to reference returned PackageContext", f.Path)
		}
	}

	// PackageVars should contain balances and total, not _.
	if !pkg.PackageVars["balances"] || !pkg.PackageVars["total"] {
		t.Errorf("expected PackageVars to contain balances and total, got %+v", pkg.PackageVars)
	}
	if pkg.PackageVars["_"] {
		t.Errorf("blank identifier _ should not be in PackageVars")
	}

	// Methods should not be in Functions.
	if pkg.Functions["MethodShouldNotBeInFunctions"] != nil {
		t.Errorf("method with receiver should not be collected into PackageContext.Functions")
	}

	// AuthHelpers (direct and transitive).
	for _, name := range []string{"requireUserCall", "guardCaller", "callerCompare", "Withdraw"} {
		if !pkg.AuthHelpers[name] {
			t.Errorf("expected %q in AuthHelpers, got %+v", name, pkg.AuthHelpers)
		}
	}
	for _, name := range []string{"setBalance", "payout", "cycleA", "cycleB"} {
		if pkg.AuthHelpers[name] {
			t.Errorf("did not expect %q in AuthHelpers", name)
		}
	}

	// ExternalCallers (direct and transitive).
	for _, name := range []string{"payout", "triggerPayout", "notify", "Withdraw"} {
		if !pkg.ExternalCallers[name] {
			t.Errorf("expected %q in ExternalCallers, got %+v", name, pkg.ExternalCallers)
		}
	}
	for _, name := range []string{"formatOnly", "setBalance", "requireUserCall", "cycleA"} {
		if pkg.ExternalCallers[name] {
			t.Errorf("did not expect %q in ExternalCallers", name)
		}
	}

	// StateMutators (direct and transitive).
	for _, name := range []string{"setBalance", "clearBalance", "bumpTotal", "Withdraw"} {
		if !pkg.StateMutators[name] {
			t.Errorf("expected %q in StateMutators, got %+v", name, pkg.StateMutators)
		}
	}
	for _, name := range []string{"localShadowOnly", "payout", "formatOnly", "cycleA"} {
		if pkg.StateMutators[name] {
			t.Errorf("did not expect %q in StateMutators", name)
		}
	}
}

type capturePkgRule struct {
	seen map[string]*PackageContext
}

func (r *capturePkgRule) Meta() RuleMetadata {
	return RuleMetadata{ID: "AEG999", Title: "Capture", Category: "test", Severity: SeverityInfo}
}

func (r *capturePkgRule) Check(ctx *FileContext) []Finding {
	r.seen[ctx.Path] = ctx.Package
	return nil
}

func TestEngine_WiresPackageContext(t *testing.T) {
	t.Run("AnalyzeSource sets non-nil Package", func(t *testing.T) {
		cap := &capturePkgRule{seen: map[string]*PackageContext{}}
		eng := NewEngine([]Rule{cap})
		eng.AnalyzeSource("r/demo/a/a.gno", []byte("package a\nvar x int\nfunc F() { x = 1 }\n"), Options{})
		pkg := cap.seen["r/demo/a/a.gno"]
		if pkg == nil {
			t.Fatalf("expected non-nil PackageContext in AnalyzeSource")
		}
		if !pkg.PackageVars["x"] || !pkg.StateMutators["F"] {
			t.Errorf("unexpected PackageContext contents: vars=%v mutators=%v", pkg.PackageVars, pkg.StateMutators)
		}
	})

	t.Run("AnalyzeFiles groups by directory", func(t *testing.T) {
		cap := &capturePkgRule{seen: map[string]*PackageContext{}}
		eng := NewEngine([]Rule{cap})
		eng.AnalyzeFiles("multi", map[string][]byte{
			"r/demo/a/state.gno": []byte("package a\nvar x int\n"),
			"r/demo/a/logic.gno": []byte("package a\nfunc Mut() { x++ }\n"),
			"r/demo/b/other.gno": []byte("package b\nvar y int\n"),
		}, Options{})

		pkgA1 := cap.seen["r/demo/a/state.gno"]
		pkgA2 := cap.seen["r/demo/a/logic.gno"]
		pkgB := cap.seen["r/demo/b/other.gno"]

		if pkgA1 == nil || pkgA1 != pkgA2 {
			t.Fatalf("expected sibling files in r/demo/a to share one PackageContext")
		}
		if pkgB == nil || pkgB == pkgA1 {
			t.Fatalf("expected files in different directories to have distinct PackageContexts")
		}
		if !pkgA1.StateMutators["Mut"] {
			t.Errorf("expected Mut to be recognized as StateMutator using sibling var x")
		}
	})

	t.Run("AnalyzePath groups by directory on disk", func(t *testing.T) {
		tmp := t.TempDir()
		dirA := filepath.Join(tmp, "r", "demo", "a")
		dirB := filepath.Join(tmp, "r", "demo", "b")
		if err := os.MkdirAll(dirA, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dirB, 0o755); err != nil {
			t.Fatal(err)
		}
		fA1 := filepath.Join(dirA, "state.gno")
		fA2 := filepath.Join(dirA, "logic.gno")
		fB := filepath.Join(dirB, "other.gno")
		if err := os.WriteFile(fA1, []byte("package a\nvar count int\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fA2, []byte("package a\nfunc Inc() { count++ }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fB, []byte("package b\nvar z int\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		cap := &capturePkgRule{seen: map[string]*PackageContext{}}
		eng := NewEngine([]Rule{cap})
		res, err := eng.AnalyzePath(tmp, Options{})
		if err != nil {
			t.Fatalf("AnalyzePath failed: %v", err)
		}
		if res.FilesScanned != 3 {
			t.Fatalf("expected 3 files scanned, got %d", res.FilesScanned)
		}
		if cap.seen[fA1] == nil || cap.seen[fA1] != cap.seen[fA2] {
			t.Fatalf("expected sibling files in dirA to share PackageContext")
		}
		if cap.seen[fB] == nil || cap.seen[fB] == cap.seen[fA1] {
			t.Fatalf("expected dirB to have distinct PackageContext")
		}
		if !cap.seen[fA1].StateMutators["Inc"] {
			t.Errorf("expected Inc in StateMutators across sibling files on disk")
		}
	})
}
