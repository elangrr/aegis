package rules

import (
	"testing"

	"github.com/elangrr/aegis/internal/analyzer"
)

func runAdvancedRule(t *testing.T, ruleID, path, src string) []analyzer.Finding {
	t.Helper()
	var target analyzer.Rule
	for _, r := range AdvancedRules() {
		if r.Meta().ID == ruleID {
			target = r
			break
		}
	}
	if target == nil {
		t.Fatalf("rule %s not found in AdvancedRules()", ruleID)
	}
	ctx, err := analyzer.ParseSource(path, []byte(src))
	if err != nil {
		t.Fatalf("ParseSource(%s) failed: %v", path, err)
	}
	return target.Check(ctx)
}

func TestAdvancedRulesMetadata(t *testing.T) {
	rules := AdvancedRules()
	if len(rules) != 6 {
		t.Fatalf("expected 6 advanced rules, got %d", len(rules))
	}

	want := []struct {
		id       string
		severity analyzer.Severity
		category string
	}{
		{"AEG015", analyzer.SeverityHigh, "access-control"},
		{"AEG016", analyzer.SeverityMedium, "arithmetic"},
		{"AEG017", analyzer.SeverityMedium, "security"},
		{"AEG018", analyzer.SeverityMedium, "dos"},
		{"AEG019", analyzer.SeverityHigh, "realm-crossing"},
		{"AEG020", analyzer.SeverityHigh, "value-transfer"},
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

	all := All()
	foundIDs := make(map[string]bool)
	for _, r := range all {
		foundIDs[r.Meta().ID] = true
	}
	for _, w := range want {
		if !foundIDs[w.id] {
			t.Errorf("All() is missing rule %s", w.id)
		}
	}
}

func TestAEG015AddressValidation(t *testing.T) {
	t.Run("vulnerable_unvalidated_address_sinks", func(t *testing.T) {
		src := `package vault

var (
	admin  address
	owners *Tree
)

func SetAdmin(cur realm, next address) {
	admin = next
}

func AddOwner(cur realm, member address) {
	owners.Set(member.String(), true)
}

func Payout(cur realm, recipient address, amt int64) {
	b.SendCoins(cur.Address(), recipient, coins)
}

func SendToken(cur realm, to address, amt int64) {
	token.Transfer(to, amt)
}

func MintToken(cur realm, to address, amt int64) {
	token.Mint(to, amt)
}
`
		findings := runAdvancedRule(t, "AEG015", "r/demo/vault/vault.gno", src)
		if len(findings) != 5 {
			t.Fatalf("expected 5 findings, got %d: %+v", len(findings), findings)
		}
	})

	t.Run("safe_validated_or_non_sink_address", func(t *testing.T) {
		src := `package vault

var (
	admin    address
	balances *Tree
)

func SetAdminValid(cur realm, next address) {
	if !next.IsValid() {
		panic("invalid address")
	}
	admin = next
}

func SetAdminNonEmpty(cur realm, next address) {
	if next == "" {
		panic("empty address")
	}
	admin = next
}

func SetAdminNotEmpty(cur realm, next address) {
	if next != "" {
		admin = next
	}
}

func PayoutChecked(cur realm, recipient address, amt int64) {
	if recipient.String() == "" {
		panic("empty")
	}
	b.SendCoins(cur.Address(), recipient, coins)
}

func BalanceOf(addr address) int64 {
	raw, ok := balances.Get(addr.String())
	if !ok {
		return 0
	}
	return raw.(int64)
}
`
		findings := runAdvancedRule(t, "AEG015", "r/demo/vault/vault.gno", src)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
		}
	})
}

func TestAEG016DivBeforeMul(t *testing.T) {
	t.Run("vulnerable_integer_div_before_mul", func(t *testing.T) {
		src := `package pool

func CalcFee(amount, bps, denom int64) int64 {
	a := (amount / denom) * bps
	b := amount / denom * bps
	c := bps * (amount / denom)
	return a + b + c
}
`
		findings := runAdvancedRule(t, "AEG016", "r/demo/pool/pool.gno", src)
		if len(findings) != 3 {
			t.Fatalf("expected 3 findings, got %d: %+v", len(findings), findings)
		}
	})

	t.Run("safe_mul_before_div_and_floats", func(t *testing.T) {
		src := `package pool

func CalcSafe(amount, bps, denom int64) int64 {
	a := (amount * bps) / denom
	b := amount * bps / denom
	return a + b
}

func CalcFloat(x, y, z float64) float64 {
	a := (x / y) * z
	b := (10.0 / 3.0) * 2.0
	c := (float64(10) / float64(3)) * float64(2)
	return a + b + c
}
`
		findings := runAdvancedRule(t, "AEG016", "r/demo/pool/pool.gno", src)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
		}
	})
}

func TestAEG017RenderInjection(t *testing.T) {
	t.Run("vulnerable_html_and_markdown_injection", func(t *testing.T) {
		src := `package board

import "gno.land/p/nt/ufmt/v0"

var userBio string
var userURL string

func Render(path string) string {
	out := "<script>alert(1)</script>" + path
	out += ufmt.Sprintf("<iframe src=\"%s\"></iframe>", userURL)
	out += ufmt.Sprintf("<a href=%s>visit</a>", userURL)
	out += "<img src=x onerror=" + userBio + ">"
	out += ufmt.Sprintf("[click](javascript:%s)", path)
	out += ufmt.Sprintf("[%s](%s)", userBio, userURL)
	out += "[profile](" + userURL + ")"
	return out
}
`
		findings := runAdvancedRule(t, "AEG017", "r/demo/board/board.gno", src)
		if len(findings) != 7 {
			t.Fatalf("expected 7 findings, got %d: %+v", len(findings), findings)
		}
	})

	t.Run("safe_markdown_render", func(t *testing.T) {
		src := `package board

import "gno.land/p/nt/ufmt/v0"

func escapeURL(s string) string { return s }

func Render(path string) string {
	out := "# Board\n\n"
	out += ufmt.Sprintf("| [%s](/r/demo/board:%s) |\n", path, path)
	out += ufmt.Sprintf("[safe](%s)\n", escapeURL(path))
	out += "[profile](" + escapeURL(path) + ")\n"
	out += "[home](/r/demo/board)\n"
	return out
}
`
		findings := runAdvancedRule(t, "AEG017", "r/demo/board/board.gno", src)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
		}
	})
}

func TestAEG018UnboundedSliceGrowth(t *testing.T) {
	t.Run("vulnerable_unbounded_append_in_exported_realm_func", func(t *testing.T) {
		src := `package registry

type store struct {
	logs []string
}

var (
	entries []string
	state   store
)

func AddEntry(cur realm, item string) {
	entries = append(entries, item)
}

func AddLog(cur realm, msg string) {
	state.logs = append(state.logs, msg)
}
`
		findings := runAdvancedRule(t, "AEG018", "r/demo/registry/registry.gno", src)
		if len(findings) != 2 {
			t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
		}
	})

	t.Run("safe_bounded_or_local_or_unexported", func(t *testing.T) {
		src := `package registry

const maxEntries = 100

var entries []string

func AddEntryCapped(cur realm, item string) {
	if len(entries) >= maxEntries {
		panic("too many entries")
	}
	entries = append(entries, item)
}

func AddEntryCappedVar(cur realm, item string) {
	n := len(entries)
	if n >= maxEntries {
		panic("full")
	}
	entries = append(entries, item)
}

func BuildLocal(cur realm, item string) []string {
	var local []string
	local = append(local, item)
	return local
}

func internalAppend(item string) {
	entries = append(entries, item)
}
`
		findings := runAdvancedRule(t, "AEG018", "r/demo/registry/registry.gno", src)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
		}
	})

	t.Run("safe_non_realm_package", func(t *testing.T) {
		src := `package helper

var items []string

func Add(x string) {
	items = append(items, x)
}
`
		findings := runAdvancedRule(t, "AEG018", "p/demo/helper/helper.gno", src)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for non-realm package, got %d: %+v", len(findings), findings)
		}
	})
}

func TestAEG019RealmShadowing(t *testing.T) {
	t.Run("vulnerable_shadowing_realm_param", func(t *testing.T) {
		src := `package vault

func Deposit(cur realm, items []int) {
	crossing()
	if true {
		cur := "shadowed"
		_ = cur
	}
	for cur := range items {
		_ = cur
	}
}

func Withdraw(r realm) {
	crossing()
	if true {
		var r int
		_ = r
	}
}
`
		findings := runAdvancedRule(t, "AEG019", "r/demo/vault/vault.gno", src)
		if len(findings) != 3 {
			t.Fatalf("expected 3 findings, got %d: %+v", len(findings), findings)
		}
	})

	t.Run("safe_no_shadowing", func(t *testing.T) {
		src := `package vault

func Deposit(cur realm) {
	crossing()
	caller := cur.Previous().Address()
	_ = caller
}

func Helper(items []string) {
	cur := "not a realm param"
	_ = cur
}
`
		findings := runAdvancedRule(t, "AEG019", "r/demo/vault/vault.gno", src)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
		}
	})
}

func TestAEG020GRC20AmountValidation(t *testing.T) {
	t.Run("vulnerable_unchecked_grc20_amounts", func(t *testing.T) {
		src := `package dex

func DoTransfer(cur realm, to address, amount int64) {
	token.Transfer(to, amount)
}

func DoTransferFrom(cur realm, from, to address, amount int64) {
	token.TransferFrom(from, to, amount)
}

func DoMint(cur realm, to address, amount int64) {
	token.Mint(to, amount)
}

func DoBurn(cur realm, from address, amount uint64) {
	token.Burn(from, int64(amount))
}

func DoApprove(cur realm, spender address, amount int64) {
	token.Approve(spender, amount)
}
`
		findings := runAdvancedRule(t, "AEG020", "r/demo/dex/dex.gno", src)
		if len(findings) != 5 {
			t.Fatalf("expected 5 findings, got %d: %+v", len(findings), findings)
		}
	})

	t.Run("safe_checked_or_non_param_amounts", func(t *testing.T) {
		src := `package dex

func SafeTransfer(cur realm, to address, amount int64) {
	if amount <= 0 {
		panic("amount must be positive")
	}
	token.Transfer(to, amount)
}

func SafeMint(cur realm, to address, amount int64) {
	if amount < 0 {
		panic("negative amount")
	}
	token.Mint(to, amount)
}

func SafeBurn(cur realm, from address, amount int64) {
	if amount > 0 {
		token.Burn(from, amount)
	}
}

func SafeApprove(cur realm, spender address, amount int64) {
	if 0 >= amount {
		panic("invalid allowance")
	}
	token.Approve(spender, amount)
}

func RevokeApprove(cur realm, spender address) {
	token.Approve(spender, 0)
}

func TransferComputed(cur realm, to address) {
	amt := int64(100)
	token.Transfer(to, amt)
}
`
		findings := runAdvancedRule(t, "AEG020", "r/demo/dex/dex.gno", src)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
		}
	})
}
