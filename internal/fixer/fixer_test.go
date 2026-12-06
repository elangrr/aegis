package fixer_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/elangrr/aegis/internal/analyzer"
	"github.com/elangrr/aegis/internal/fixer"
	"github.com/elangrr/aegis/internal/rules"
)

func newTestEngine() *analyzer.Engine {
	return analyzer.NewEngine(rules.All())
}

func countRule(findings []analyzer.Finding, ruleID string) int {
	n := 0
	for _, f := range findings {
		if strings.EqualFold(f.RuleID, ruleID) {
			n++
		}
	}
	return n
}

func countSeverity(findings []analyzer.Finding, sev analyzer.Severity) int {
	n := 0
	for _, f := range findings {
		if f.Severity == sev {
			n++
		}
	}
	return n
}

func TestCanAutoFix(t *testing.T) {
	supported := []string{"AEG001", "aeg001", "AEG003", "AEG005", "AEG006", "AEG007", "AEG008", "AEG009"}
	for _, id := range supported {
		if !fixer.CanAutoFix(id) {
			t.Errorf("CanAutoFix(%q) = false, want true", id)
		}
	}

	unsupported := []string{"", "AEG002", "AEG004", "AEG010", "AEG011", "AEG999"}
	for _, id := range unsupported {
		if fixer.CanAutoFix(id) {
			t.Errorf("CanAutoFix(%q) = true, want false", id)
		}
	}
}

func TestFixEachRuleIndividually(t *testing.T) {
	tests := []struct {
		name         string
		ruleID       string
		source       string
		wantContains []string
	}{
		{
			name:   "AEG001 with cur realm",
			ruleID: "AEG001",
			source: `package vault

var total int64

func Increment(cur realm, n int64) {
	total += n
}
`,
			wantContains: []string{"\t_ = cur.Previous().Address()"},
		},
		{
			name:   "AEG001 without cur realm",
			ruleID: "AEG001",
			source: `package vault

import "chain/runtime"

var total int64

func Increment(n int64) {
	total += n
}
`,
			wantContains: []string{"\truntime.AssertOriginCall()"},
		},
		{
			name:   "AEG001 preserves crossing() as first statement",
			ruleID: "AEG001",
			source: `package vault

var total int64

func Increment(cur realm, n int64) {
	crossing()
	total += n
}
`,
			wantContains: []string{"\tcrossing()\n\t_ = cur.Previous().Address()"},
		},
		{
			name:   "AEG003 runtime.OriginCaller with cur realm",
			ruleID: "AEG003",
			source: `package vault

import "chain/runtime"

var admin address

func SetAdmin(cur realm, next address) {
	if runtime.OriginCaller() != admin {
		panic("not admin")
	}
	admin = next
}
`,
			wantContains: []string{"if cur.Previous().Address() != admin {"},
		},
		{
			name:   "AEG003 runtime.OriginCaller without cur realm",
			ruleID: "AEG003",
			source: `package vault

import "chain/runtime"

var admin address

func SetAdmin(next address) {
	if runtime.OriginCaller() != admin {
		panic("not admin")
	}
	admin = next
}
`,
			wantContains: []string{"if runtime.PreviousRealm().Address() != admin {"},
		},
		{
			name:   "AEG003 std.OriginCaller without cur realm",
			ruleID: "AEG003",
			source: `package vault

import "std"

var admin std.Address

func SetAdmin(next std.Address) {
	if std.OriginCaller() != admin {
		panic("not admin")
	}
	admin = next
}
`,
			wantContains: []string{"if std.PreviousRealm().Addr() != admin {"},
		},
		{
			name:   "AEG003 tainted variable from OriginCaller",
			ruleID: "AEG003",
			source: `package vault

import "chain/runtime"

var admin address

func SetAdmin(cur realm, next address) {
	caller := runtime.OriginCaller()
	if caller != admin {
		panic("not admin")
	}
	admin = next
}
`,
			wantContains: []string{"caller := cur.Previous().Address()"},
		},
		{
			name:   "AEG005 unchecked OriginSend slice index",
			ruleID: "AEG005",
			source: `package vault

import "chain/banker"

var totalDeposited int64

func Deposit(cur realm) {
	_ = cur.Previous().Address()
	sent := banker.OriginSend()
	amt := sent[0].Amount
	totalDeposited += amt
}
`,
			wantContains: []string{`if len(sent) != 1 || sent[0].Denom != "ugnot" || sent[0].Amount <= 0 { panic("invalid coin payment") }`},
		},
		{
			name:   "AEG006 state mutation after SendCoins",
			ruleID: "AEG006",
			source: `package vault

import (
	"chain/banker"
	"chain/runtime"
)

var totalDeposited int64

func Withdraw(cur realm, amount int64) {
	caller := cur.Previous().Address()
	if amount <= 0 {
		panic("invalid amount")
	}
	b := banker.NewBanker(banker.BankerTypeRealmSend)
	b.SendCoins(runtime.CurrentRealm().Address(), caller, banker.Coins{banker.NewCoin("ugnot", amount)})
	totalDeposited -= amount
}
`,
			wantContains: []string{"\ttotalDeposited -= amount\n\tb.SendCoins("},
		},
		{
			name:   "AEG006 state mutation after external realm call",
			ruleID: "AEG006",
			source: `package vault

import ext "gno.land/r/demo/other"

var totalDeposited int64

func Notify(cur realm, amount int64) {
	_ = cur.Previous().Address()
	ext.Ping(amount)
	totalDeposited -= amount
}
`,
			wantContains: []string{"\ttotalDeposited -= amount\n\text.Ping(amount)"},
		},
		{
			name:   "AEG007 unbounded Iterate callback",
			ruleID: "AEG007",
			source: `package vault

import "gno.land/p/nt/avl/v0"

var balances = avl.NewTree()

func Render(path string) string {
	res := ""
	balances.Iterate("", "", func(k string, v any) bool {
		res += k + "\n"
		return false
	})
	return res
}
`,
			wantContains: []string{
				"\taegisIterCount := 0\n\tbalances.Iterate(",
				"\t\tif aegisIterCount >= 50 { return true }; aegisIterCount++",
			},
		},
		{
			name:   "AEG007 unbounded ReverseIterate callback",
			ruleID: "AEG007",
			source: `package vault

import "gno.land/p/nt/avl/v0"

var balances = avl.NewTree()

func Render(path string) string {
	res := ""
	balances.ReverseIterate("", "", func(k string, v any) bool {
		res += k + "\n"
		return false
	})
	return res
}
`,
			wantContains: []string{
				"\taegisIterCount := 0\n\tbalances.ReverseIterate(",
				"\t\tif aegisIterCount >= 50 { return true }; aegisIterCount++",
			},
		},
		{
			name:   "AEG008 panic with string literal in Render",
			ruleID: "AEG008",
			source: `package vault

func Render(path string) string {
	if path == "boom" {
		panic("render crash")
	}
	return "ok"
}
`,
			wantContains: []string{`return "error: render crash"`},
		},
		{
			name:   "AEG008 panic with non-literal arg in Render",
			ruleID: "AEG008",
			source: `package vault

func Render(path string) string {
	if path == "boom" {
		panic(path)
	}
	return "ok"
}
`,
			wantContains: []string{`return "error"`},
		},
		{
			name:   "AEG009 discarded error with :=",
			ruleID: "AEG009",
			source: `package vault

import "strconv"

func ParseNum(raw string) int {
	n, _ := strconv.Atoi(raw)
	return n
}
`,
			wantContains: []string{
				"\tn, err := strconv.Atoi(raw)",
				"\tif err != nil { panic(err.Error()) }",
			},
		},
		{
			name:   "AEG009 discarded error with =",
			ruleID: "AEG009",
			source: `package vault

import "strconv"

func ParseNum(raw string) int {
	var n int
	var err error
	n, _ = strconv.Atoi(raw)
	_ = err
	return n
}
`,
			wantContains: []string{
				"\tn, err = strconv.Atoi(raw)",
				"\tif err != nil { panic(err.Error()) }",
			},
		},
	}

	eng := newTestEngine()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := eng.AnalyzeSource("r/demo/vault/vault.gno", []byte(tc.source), analyzer.Options{})
			if len(before.ParseErrors) > 0 {
				t.Fatalf("input source failed to parse: %+v", before.ParseErrors)
			}
			if countRule(before.Findings, tc.ruleID) == 0 {
				t.Fatalf("expected finding for %s before fix, got: %+v", tc.ruleID, before.Findings)
			}

			res := fixer.Apply("r/demo/vault/vault.gno", tc.source, before.Findings, tc.ruleID, 0)
			if !res.Changed {
				t.Fatalf("expected Changed=true for %s (unfixable=%v)", tc.ruleID, res.Unfixable)
			}
			if len(res.Applied) == 0 {
				t.Fatalf("expected at least one AppliedFix for %s", tc.ruleID)
			}
			if len(res.Diff) == 0 {
				t.Fatalf("expected non-empty Diff for %s", tc.ruleID)
			}

			for _, want := range tc.wantContains {
				if !strings.Contains(res.Fixed, want) {
					t.Errorf("fixed source missing %q\n--- fixed ---\n%s", want, res.Fixed)
				}
			}

			if _, err := analyzer.ParseSource("r/demo/vault/vault.gno", []byte(res.Fixed)); err != nil {
				t.Fatalf("fixed source failed to parse: %v\n--- fixed ---\n%s", err, res.Fixed)
			}

			after := eng.AnalyzeSource("r/demo/vault/vault.gno", []byte(res.Fixed), analyzer.Options{})
			if len(after.ParseErrors) > 0 {
				t.Fatalf("after-analysis parse errors: %+v", after.ParseErrors)
			}
			if got := countRule(after.Findings, tc.ruleID); got != 0 {
				t.Errorf("expected 0 %s findings after fix, got %d: %+v\n--- fixed ---\n%s", tc.ruleID, got, after.Findings, res.Fixed)
			}
		})
	}
}

func TestFixAllVulnerableVault(t *testing.T) {
	vaultPath := filepath.Join("..", "..", "examples", "vulnerable_vault", "vault.gno")
	rawBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read %s: %v", vaultPath, err)
	}
	src := string(rawBytes)

	eng := newTestEngine()
	before := eng.AnalyzeSource("vault.gno", rawBytes, analyzer.Options{})
	if len(before.ParseErrors) > 0 {
		t.Fatalf("vault.gno parse errors: %+v", before.ParseErrors)
	}

	beforeCrit := countSeverity(before.Findings, analyzer.SeverityCritical)
	beforeHigh := countSeverity(before.Findings, analyzer.SeverityHigh)
	if beforeCrit < 2 || beforeHigh < 2 {
		t.Fatalf("expected at least 2 critical and 2 high findings before fix, got critical=%d high=%d", beforeCrit, beforeHigh)
	}

	res := fixer.Apply("vault.gno", src, before.Findings, "", 0)
	if !res.Changed {
		t.Fatalf("expected Fix All to modify vault.gno")
	}
	if len(res.Applied) < 7 {
		t.Fatalf("expected at least 7 applied fixes on vault.gno, got %d: %+v (unfixable=%v)", len(res.Applied), res.Applied, res.Unfixable)
	}
	if len(res.Unfixable) == 0 {
		t.Fatalf("expected non-auto-fixable rules (AEG004/AEG010/AEG011) in Unfixable")
	}
	if len(res.Diff) == 0 {
		t.Fatalf("expected non-empty Diff for Fix All")
	}

	if _, err := analyzer.ParseSource("vault.gno", []byte(res.Fixed)); err != nil {
		t.Fatalf("fixed vault.gno failed to parse: %v\n--- fixed ---\n%s", err, res.Fixed)
	}

	after := eng.AnalyzeSource("vault.gno", []byte(res.Fixed), analyzer.Options{})
	if len(after.ParseErrors) > 0 {
		t.Fatalf("fixed vault.gno analysis parse errors: %+v", after.ParseErrors)
	}

	afterCrit := countSeverity(after.Findings, analyzer.SeverityCritical)
	afterHigh := countSeverity(after.Findings, analyzer.SeverityHigh)
	if afterCrit != 0 {
		t.Errorf("expected 0 critical findings after Fix All, got %d: %+v", afterCrit, after.Findings)
	}
	if afterHigh >= beforeHigh {
		t.Errorf("expected high findings to drop after Fix All: before=%d after=%d", beforeHigh, afterHigh)
	}

	for _, fixedRule := range []string{"AEG001", "AEG003", "AEG005", "AEG006", "AEG007", "AEG008", "AEG009"} {
		if got := countRule(after.Findings, fixedRule); got != 0 {
			t.Errorf("expected 0 %s findings after Fix All on vault.gno, got %d", fixedRule, got)
		}
	}
}

func TestApplySingleTargetLeavesOthersUntouched(t *testing.T) {
	vaultPath := filepath.Join("..", "..", "examples", "vulnerable_vault", "vault.gno")
	rawBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read %s: %v", vaultPath, err)
	}
	src := string(rawBytes)

	eng := newTestEngine()
	before := eng.AnalyzeSource("vault.gno", rawBytes, analyzer.Options{})

	var target analyzer.Finding
	for _, f := range before.Findings {
		if f.RuleID == "AEG008" {
			target = f
			break
		}
	}
	if target.RuleID == "" {
		t.Fatalf("expected AEG008 finding in vault.gno")
	}

	res := fixer.Apply("vault.gno", src, before.Findings, "AEG008", target.Line)
	if !res.Changed || len(res.Applied) != 1 || res.Applied[0].RuleID != "AEG008" {
		t.Fatalf("expected exactly 1 AEG008 fix applied, got changed=%v applied=%+v", res.Changed, res.Applied)
	}

	after := eng.AnalyzeSource("vault.gno", []byte(res.Fixed), analyzer.Options{})
	if countRule(after.Findings, "AEG008") != 0 {
		t.Errorf("expected AEG008 to be resolved")
	}
	if countRule(after.Findings, "AEG003") == 0 {
		t.Errorf("expected AEG003 to remain untouched")
	}
}

func TestBuildDiff(t *testing.T) {
	t.Run("identical inputs return empty diff", func(t *testing.T) {
		diff := fixer.BuildDiff("a\nb\nc", "a\nb\nc")
		if len(diff) != 0 {
			t.Fatalf("expected empty diff, got %+v", diff)
		}
	})

	t.Run("replacement and insertion produce removed, added, and context lines", func(t *testing.T) {
		orig := strings.Join([]string{
			"line1",
			"line2",
			"old3",
			"line4",
			"line5",
		}, "\n")
		fixed := strings.Join([]string{
			"line1",
			"line2",
			"new3",
			"added3b",
			"line4",
			"line5",
		}, "\n")

		diff := fixer.BuildDiff(orig, fixed)
		if len(diff) == 0 {
			t.Fatalf("expected non-empty diff")
		}

		var removed, added, ctxCount int
		for _, dl := range diff {
			switch dl.Kind {
			case "removed":
				removed++
				if dl.Text != "old3" || dl.Line != 3 {
					t.Errorf("unexpected removed line: %+v", dl)
				}
			case "added":
				added++
			case "context":
				ctxCount++
			default:
				t.Errorf("unexpected diff kind %q", dl.Kind)
			}
		}
		if removed != 1 {
			t.Errorf("removed = %d, want 1", removed)
		}
		if added != 2 {
			t.Errorf("added = %d, want 2", added)
		}
		if ctxCount == 0 {
			t.Errorf("expected context lines in diff, got 0")
		}
	})
}
