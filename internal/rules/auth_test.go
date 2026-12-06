package rules

import (
	"strings"
	"testing"

	"github.com/elangrr/aegis/internal/analyzer"
)

func runAuthRule(t *testing.T, ruleID, path, src string) []analyzer.Finding {
	t.Helper()
	var target analyzer.Rule
	for _, r := range AuthRules() {
		if r.Meta().ID == ruleID {
			target = r
			break
		}
	}
	if target == nil {
		t.Fatalf("rule %s not found in AuthRules()", ruleID)
	}
	ctx, err := analyzer.ParseSource(path, []byte(src))
	if err != nil {
		t.Fatalf("ParseSource(%s) failed: %v", path, err)
	}
	return target.Check(ctx)
}

func TestAuthRulesMetadata(t *testing.T) {
	rules := AuthRules()
	if len(rules) != 4 {
		t.Fatalf("expected 4 auth rules, got %d", len(rules))
	}

	want := []struct {
		id       string
		severity analyzer.Severity
		category string
	}{
		{"AEG001", analyzer.SeverityHigh, "access-control"},
		{"AEG002", analyzer.SeverityHigh, "realm-crossing"},
		{"AEG003", analyzer.SeverityCritical, "access-control"},
		{"AEG004", analyzer.SeverityMedium, "access-control"},
	}

	for i, w := range want {
		meta := rules[i].Meta()
		if meta.ID != w.id {
			t.Errorf("rule[%d].ID = %q, want %q", i, meta.ID, w.id)
		}
		if meta.Severity != w.severity {
			t.Errorf("rule[%s].Severity = %q, want %q", w.id, meta.Severity, w.severity)
		}
		if meta.Category != w.category {
			t.Errorf("rule[%s].Category = %q, want %q", w.id, meta.Category, w.category)
		}
		if meta.Title == "" || meta.Description == "" || meta.Suggestion == "" {
			t.Errorf("rule[%s] has empty metadata fields: %+v", w.id, meta)
		}
	}
}

func TestAuthGNO001(t *testing.T) {
	t.Run("vulnerable_state_mutations_and_coin_transfers", func(t *testing.T) {
		src := `package vault

import "chain/banker"

var (
	fee   int64
	store *Tree
)

func SetFee(newFee int64) {
	fee = newFee
}

func UpdateRecord(k, v string) {
	store.Set(k, v)
}

func Withdraw(to string, amt int64) {
	banker.SendCoins("realm", to, amt)
}

func Mint(cur realm, to string, amt int64) {
	crossing()
	banker.IssueCoins(to, "ugnot", amt)
}
`
		findings := runAuthRule(t, "AEG001", "r/demo/vault/vault.gno", src)
		wantLines := []int{10, 14, 18, 22}
		if len(findings) != len(wantLines) {
			t.Fatalf("expected %d findings, got %d: %+v", len(wantLines), len(findings), findings)
		}
		for i, line := range wantLines {
			if findings[i].RuleID != "AEG001" {
				t.Errorf("finding[%d].RuleID = %q, want AEG001", i, findings[i].RuleID)
			}
			if findings[i].Line != line {
				t.Errorf("finding[%d].Line = %d, want %d (msg: %s)", i, findings[i].Line, line, findings[i].Message)
			}
		}
	})

	t.Run("safe_authorized_functions_and_getters", func(t *testing.T) {
		src := `package vault

import (
	"chain/banker"
	"chain/runtime"
)

var (
	admin string
	fee   int64
	store *Tree
)

func SetFee(cur realm, newFee int64) {
	crossing()
	if runtime.PreviousRealm().Address() != admin {
		panic("unauthorized")
	}
	fee = newFee
}

func UpdateWithOwnable(cur realm, k, v string) {
	crossing()
	ownable.AssertOwnedByCurrent()
	store.Set(k, v)
}

func WithdrawWithGuard(cur realm, to string, amt int64) {
	crossing()
	requireAdmin()
	banker.SendCoins("realm", to, amt)
}

func TransferWithCallerVar(caller string, newFee int64) {
	if caller != admin {
		panic("unauthorized")
	}
	fee = newFee
}

func Render(path string) string {
	store.Set("last", path)
	return "ok"
}

func GetFee() int64 {
	return fee
}

func IsPaused() bool {
	return fee == 0
}

func BalanceOf(addr string) int64 {
	return 0
}

func TotalSupply() int64 {
	return fee
}

func helperMutate(newFee int64) {
	fee = newFee
}

func ShadowLocal(newFee int64) int64 {
	fee := newFee
	fee++
	return fee
}
`
		findings := runAuthRule(t, "AEG001", "r/demo/vault/vault.gno", src)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for safe realm code, got %d: %+v", len(findings), findings)
		}
	})

	t.Run("safe_pure_package_not_realm", func(t *testing.T) {
		src := `package counter

var count int64

func Increment() {
	count++
}
`
		findings := runAuthRule(t, "AEG001", "p/demo/counter/counter.gno", src)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for pure package p/, got %d: %+v", len(findings), findings)
		}
	})

	t.Run("safe_multifile_sibling_auth_helper", func(t *testing.T) {
		eng := analyzer.NewEngine([]analyzer.Rule{&gno001Rule{}})
		res := eng.AnalyzeFiles("r/demo/vault", map[string][]byte{
			"r/demo/vault/auth_helpers.gno": []byte(`package vault

import "chain/runtime"

func directCaller(cur realm) address {
	return runtime.PreviousRealm().Address()
}

func requireUserCall(cur realm) {
	if directCaller(cur) == "" {
		panic("unauthorized")
	}
}
`),
			"r/demo/vault/state.gno": []byte(`package vault

var fee int64

func writeFee(v int64) {
	fee = v
}
`),
			"r/demo/vault/realm.gno": []byte(`package vault

func UpdateFee(cur realm, newFee int64) {
	crossing()
	requireUserCall(cur)
	writeFee(newFee)
}

func SetFeeDirect(cur realm, newFee int64) {
	crossing()
	_ = directCaller(cur)
	fee = newFee
}
`),
		}, analyzer.Options{})
		if len(res.ParseErrors) > 0 {
			t.Fatalf("unexpected parse errors: %+v", res.ParseErrors)
		}
		if len(res.Findings) != 0 {
			t.Fatalf("expected 0 AEG001 findings when calling sibling auth helpers, got %d: %+v", len(res.Findings), res.Findings)
		}
	})

	t.Run("vulnerable_multifile_sibling_state_mutator_without_auth", func(t *testing.T) {
		eng := analyzer.NewEngine([]analyzer.Rule{&gno001Rule{}})
		res := eng.AnalyzeFiles("r/demo/vault", map[string][]byte{
			"r/demo/vault/store.gno": []byte(`package vault

var fee int64

func setFeeInternal(v int64) {
	fee = v
}
`),
			"r/demo/vault/realm.gno": []byte(`package vault

func UpdateFee(cur realm, newFee int64) {
	crossing()
	setFeeInternal(newFee)
}
`),
		}, analyzer.Options{})
		if len(res.ParseErrors) > 0 {
			t.Fatalf("unexpected parse errors: %+v", res.ParseErrors)
		}
		if len(res.Findings) != 1 {
			t.Fatalf("expected 1 AEG001 finding for unauthenticated sibling helper mutation, got %d: %+v", len(res.Findings), res.Findings)
		}
		if res.Findings[0].RuleID != "AEG001" || res.Findings[0].File != "r/demo/vault/realm.gno" {
			t.Errorf("unexpected finding: %+v", res.Findings[0])
		}
	})

	t.Run("vulnerable_multifile_realm_propagation_to_sibling_store", func(t *testing.T) {
		eng := analyzer.NewEngine([]analyzer.Rule{&gno001Rule{}})
		res := eng.AnalyzeFiles("custompkg", map[string][]byte{
			"custompkg/render.gno": []byte(`package custom

func Render(path string) string {
	return "ok"
}
`),
			"custompkg/store.gno": []byte(`package custom

var count int64

func Reset() {
	count = 0
}
`),
		}, analyzer.Options{})
		if len(res.ParseErrors) > 0 {
			t.Fatalf("unexpected parse errors: %+v", res.ParseErrors)
		}
		if len(res.Findings) != 1 {
			t.Fatalf("expected 1 AEG001 finding in sibling store.gno after realm propagation, got %d: %+v", len(res.Findings), res.Findings)
		}
		if res.Findings[0].RuleID != "AEG001" || res.Findings[0].File != "custompkg/store.gno" {
			t.Errorf("unexpected finding: %+v", res.Findings[0])
		}
	})
}

func TestAuthGNO002(t *testing.T) {
	t.Run("vulnerable_crossing_without_cur_realm", func(t *testing.T) {
		src := `package demo

func BadCross(x int) {
	crossing()
	_ = x
}
`
		findings := runAuthRule(t, "AEG002", "r/demo/cross/cross.gno", src)
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
		}
		if findings[0].RuleID != "AEG002" || findings[0].Line != 3 {
			t.Errorf("got finding (%s, line %d), want (AEG002, line 3)", findings[0].RuleID, findings[0].Line)
		}
	})

	t.Run("vulnerable_crossing_not_first_and_duplicate", func(t *testing.T) {
		src := `package demo

func BadOrder(cur realm, x int) {
	y := x + 1
	crossing()
	_ = y
}

func DoubleCross(cur realm) {
	crossing()
	crossing()
}
`
		findings := runAuthRule(t, "AEG002", "r/demo/cross/cross.gno", src)
		wantLines := []int{5, 11}
		if len(findings) != len(wantLines) {
			t.Fatalf("expected %d findings, got %d: %+v", len(wantLines), len(findings), findings)
		}
		for i, line := range wantLines {
			if findings[i].RuleID != "AEG002" || findings[i].Line != line {
				t.Errorf("finding[%d] = (%s, line %d), want (AEG002, line %d)", i, findings[i].RuleID, findings[i].Line, line)
			}
		}
	})

	t.Run("vulnerable_non_crossing_helper_previous_realm", func(t *testing.T) {
		src := `package demo

import "chain/runtime"

func Action(cur realm) {
	crossing()
	checkCaller()
}

func checkCaller() {
	_ = runtime.PreviousRealm().Address()
}
`
		findings := runAuthRule(t, "AEG002", "r/demo/cross/cross.gno", src)
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
		}
		if findings[0].RuleID != "AEG002" || findings[0].Line != 11 {
			t.Errorf("got finding (%s, line %d), want (AEG002, line 11)", findings[0].RuleID, findings[0].Line)
		}
	})

	t.Run("safe_valid_crossing_and_realm_helper", func(t *testing.T) {
		src := `package demo

import "chain/runtime"

func Action(cur realm) {
	crossing()
	checkCaller(cur)
}

func checkCaller(cur realm) {
	_ = runtime.PreviousRealm().Address()
}
`
		findings := runAuthRule(t, "AEG002", "r/demo/cross/cross.gno", src)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for valid crossing realm, got %d: %+v", len(findings), findings)
		}
	})

	t.Run("safe_legacy_pre_09_realm", func(t *testing.T) {
		src := `package demo

import "std"

func Action() {
	_ = std.PreviousRealm().Addr()
}
`
		findings := runAuthRule(t, "AEG002", "r/demo/legacy/legacy.gno", src)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for legacy pre-0.9 realm, got %d: %+v", len(findings), findings)
		}
	})
}

func TestAuthGNO003(t *testing.T) {
	t.Run("vulnerable_origin_caller_auth_patterns", func(t *testing.T) {
		src := `package vault

import (
	"chain/runtime"
	"std"
)

var admin string

func DirectCompare(cur realm) {
	crossing()
	if runtime.OriginCaller() != admin {
		panic("unauthorized")
	}
}

func DirectSink(cur realm) {
	crossing()
	ownable.AssertOwnedBy(std.OriginCaller())
}

func TaintedVarCompare(cur realm) {
	crossing()
	caller := runtime.OriginCaller()
	if caller != admin {
		panic("unauthorized")
	}
}

func TaintedVarSink(cur realm) {
	crossing()
	caller := std.OriginCaller()
	HasRole(caller, "admin")
}
`
		findings := runAuthRule(t, "AEG003", "r/demo/vault/vault.gno", src)
		wantLines := []int{12, 19, 25, 33}
		if len(findings) != len(wantLines) {
			t.Fatalf("expected %d findings, got %d: %+v", len(wantLines), len(findings), findings)
		}
		for i, line := range wantLines {
			if findings[i].RuleID != "AEG003" {
				t.Errorf("finding[%d].RuleID = %q, want AEG003", i, findings[i].RuleID)
			}
			if findings[i].Line != line {
				t.Errorf("finding[%d].Line = %d, want %d", i, findings[i].Line, line)
			}
			if !strings.Contains(findings[i].Message, "tx.origin") || !strings.Contains(findings[i].Message, "PreviousRealm") {
				t.Errorf("finding[%d].Message missing tx.origin/PreviousRealm explanation: %q", i, findings[i].Message)
			}
		}
	})

	t.Run("safe_previous_realm_and_non_auth_origin_usage", func(t *testing.T) {
		src := `package vault

import "chain/runtime"

var admin string

func SafeAuth(cur realm) {
	crossing()
	caller := runtime.PreviousRealm().Address()
	if caller != admin {
		panic("unauthorized")
	}
}

func SafeLogging(cur realm) {
	crossing()
	origin := runtime.OriginCaller()
	emitEvent("Action", string(origin))
}
`
		findings := runAuthRule(t, "AEG003", "r/demo/vault/vault.gno", src)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for safe auth/logging, got %d: %+v", len(findings), findings)
		}
	})
}

func TestAuthGNO004(t *testing.T) {
	t.Run("vulnerable_hardcoded_bech32_addresses", func(t *testing.T) {
		src := `package vault

import "chain/banker"

var admin = address("g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5")

func Payout(cur realm, amt int64) {
	crossing()
	banker.SendCoins("realm", "g1234567890abcdefghijklmnopqrstuvwxyz123", amt)
}
`
		findings := runAuthRule(t, "AEG004", "r/demo/vault/vault.gno", src)
		wantLines := []int{5, 9}
		if len(findings) != len(wantLines) {
			t.Fatalf("expected %d findings, got %d: %+v", len(wantLines), len(findings), findings)
		}
		for i, line := range wantLines {
			if findings[i].RuleID != "AEG004" || findings[i].Line != line {
				t.Errorf("finding[%d] = (%s, line %d), want (AEG004, line %d)", i, findings[i].RuleID, findings[i].Line, line)
			}
		}
	})

	t.Run("safe_test_file_and_configurable_addresses", func(t *testing.T) {
		testSrc := `package vault

var testAdmin = address("g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5")
`
		findings := runAuthRule(t, "AEG004", "r/demo/vault/vault_test.gno", testSrc)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings in _test.gno file, got %d: %+v", len(findings), findings)
		}

		prodSrc := `package vault

var admin address

func Init(adminAddr address) {
	admin = adminAddr
}

var (
	notAnAddr1 = "g1short"
	notAnAddr2 = "G1JG8MTUTU9KHHFWC4NXMUHCPFTF0PAJDHFVSQF5"
	notAnAddr3 = "x1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5"
)
`
		findings = runAuthRule(t, "AEG004", "r/demo/vault/vault.gno", prodSrc)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for configurable/non-bech32 strings, got %d: %+v", len(findings), findings)
		}
	})
}
