package rules

import (
	"testing"

	"github.com/elangrr/aegis/internal/analyzer"
)

func vdRunRule(t *testing.T, rule analyzer.Rule, path, src string) []analyzer.Finding {
	t.Helper()
	engine := analyzer.NewEngine([]analyzer.Rule{rule})
	res := engine.AnalyzeSource(path, []byte(src), analyzer.Options{})
	if len(res.ParseErrors) > 0 {
		t.Fatalf("unexpected parse errors for %s: %+v", path, res.ParseErrors)
	}
	return res.Findings
}

func TestValueDoS_Metadata(t *testing.T) {
	rules := ValueDoSRules()
	if len(rules) != 4 {
		t.Fatalf("expected 4 rules from ValueDoSRules(), got %d", len(rules))
	}

	want := []struct {
		id       string
		severity analyzer.Severity
		category string
	}{
		{"AEG005", analyzer.SeverityHigh, "value-transfer"},
		{"AEG006", analyzer.SeverityCritical, "reentrancy"},
		{"AEG007", analyzer.SeverityMedium, "dos"},
		{"AEG008", analyzer.SeverityMedium, "reliability"},
	}

	for i, w := range want {
		m := rules[i].Meta()
		if m.ID != w.id || m.Severity != w.severity || m.Category != w.category {
			t.Errorf("rule[%d] meta = (%s, %s, %s), want (%s, %s, %s)",
				i, m.ID, m.Severity, m.Category, w.id, w.severity, w.category)
		}
	}
}

func TestValueDoS_GNO005(t *testing.T) {
	rule := gno005Rule{}

	vulnerable := []struct {
		name string
		src  string
	}{
		{
			name: "OriginSend indexed directly without any validation",
			src: `package vault
import "std"

func Deposit() {
	sent := std.OriginSend()
	coin := sent[0]
	_ = coin.Amount
}
`,
		},
		{
			name: "OriginSend indexed with len check but missing denom and amount check",
			src: `package vault
import "chain/banker"

func Deposit() {
	sent := banker.OriginSend()
	if len(sent) == 0 {
		panic("empty")
	}
	amt := sent[0].Amount
	_ = amt
}
`,
		},
		{
			name: "OriginSend direct chained index",
			src: `package vault
import "std"

func Deposit() {
	c := std.OriginSend()[0]
	_ = c
}
`,
		},
		{
			name: "OriginSend AmountOf assigned without amount check",
			src: `package vault
import "chain/banker"

var total int64

func Deposit() {
	sent := banker.OriginSend()
	amt := sent.AmountOf("ugnot")
	total += amt
}
`,
		},
		{
			name: "OriginSend AmountOf used directly without check",
			src: `package vault
import "std"

var total int64

func Deposit() {
	total += std.OriginSend().AmountOf("ugnot")
}
`,
		},
		{
			name: "SendCoins with unchecked parameter amount",
			src: `package vault
import "std"

func Withdraw(to std.Address, amount int64) {
	b := std.GetBanker(std.BankerTypeRealmSend)
	b.SendCoins(std.CurrentRealm().Addr(), to, std.NewCoins(std.NewCoin("ugnot", amount)))
}
`,
		},
		{
			name: "SendCoins with unchecked parameter amount via local coins var",
			src: `package vault
import "chain/banker"

func Withdraw(to address, amount int64) {
	c := banker.NewCoin("ugnot", amount)
	coins := banker.NewCoins(c)
	b := banker.NewBanker(banker.BankerTypeRealmSend)
	b.SendCoins(realmAddr, to, coins)
}
`,
		},
	}

	for _, tc := range vulnerable {
		t.Run("vuln/"+tc.name, func(t *testing.T) {
			findings := vdRunRule(t, rule, "r/demo/vault/vault.gno", tc.src)
			if len(findings) == 0 {
				t.Fatalf("expected AEG005 finding, got 0")
			}
			for _, f := range findings {
				if f.RuleID != "AEG005" {
					t.Errorf("expected RuleID AEG005, got %s", f.RuleID)
				}
			}
		})
	}

	safe := []struct {
		name string
		src  string
	}{
		{
			name: "OriginSend indexed with full len, denom, and amount validation",
			src: `package vault
import "chain/banker"

func Deposit() {
	sent := banker.OriginSend()
	if len(sent) != 1 || sent[0].Denom != "ugnot" || sent[0].Amount <= 0 {
		panic("invalid coins")
	}
	_ = sent[0].Amount
}
`,
		},
		{
			name: "OriginSend coin variable with len, denom, and min amount check",
			src: `package vault
import "std"

const minDeposit int64 = 1000

func Deposit() {
	sent := std.OriginSend()
	if len(sent) < 1 {
		panic("no coins")
	}
	c := sent[0]
	if c.Denom != "ugnot" || c.Amount < minDeposit {
		panic("invalid deposit")
	}
}
`,
		},
		{
			name: "OriginSend AmountOf validated with <= 0",
			src: `package vault
import "std"

var total int64

func Deposit() {
	sent := std.OriginSend()
	amt := sent.AmountOf("ugnot")
	if amt <= 0 {
		panic("must send ugnot")
	}
	total += amt
}
`,
		},
		{
			name: "OriginSend AmountOf compared directly",
			src: `package vault
import "chain/banker"

func Deposit() {
	sent := banker.OriginSend()
	if sent.AmountOf("ugnot") < 500 {
		panic("insufficient")
	}
}
`,
		},
		{
			name: "SendCoins with parameter checked <= 0",
			src: `package vault
import "std"

func Withdraw(to std.Address, amount int64) {
	if amount <= 0 {
		panic("amount must be positive")
	}
	b := std.GetBanker(std.BankerTypeRealmSend)
	b.SendCoins(std.CurrentRealm().Addr(), to, std.NewCoins(std.NewCoin("ugnot", amount)))
}
`,
		},
		{
			name: "SendCoins with parameter checked > 0",
			src: `package vault
import "std"

func Withdraw(to std.Address, amount int64) {
	if amount > 0 {
		b := std.GetBanker(std.BankerTypeRealmSend)
		b.SendCoins(std.CurrentRealm().Addr(), to, std.NewCoins(std.NewCoin("ugnot", amount)))
	}
}
`,
		},
		{
			name: "SendCoins with constant amount",
			src: `package vault
import "std"

func Faucet(to std.Address) {
	b := std.GetBanker(std.BankerTypeRealmSend)
	b.SendCoins(std.CurrentRealm().Addr(), to, std.NewCoins(std.NewCoin("ugnot", 1000)))
}
`,
		},
	}

	for _, tc := range safe {
		t.Run("safe/"+tc.name, func(t *testing.T) {
			findings := vdRunRule(t, rule, "r/demo/vault/vault.gno", tc.src)
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
			}
		})
	}
}

func TestValueDoS_GNO006(t *testing.T) {
	rule := gno006Rule{}

	vulnerable := []struct {
		name      string
		src       string
		wantCount int
	}{
		{
			name: "AVL tree Set after SendCoins",
			src: `package vault
import (
	"std"
	"gno.land/p/demo/avl"
)

var balances *avl.Tree

func Withdraw(to std.Address, amount int64) {
	if amount <= 0 {
		panic("bad amount")
	}
	b := std.GetBanker(std.BankerTypeRealmSend)
	b.SendCoins(std.CurrentRealm().Addr(), to, std.NewCoins(std.NewCoin("ugnot", amount)))
	balances.Set(to.String(), 0)
}
`,
			wantCount: 1,
		},
		{
			name: "Package var assignment after SendCoins",
			src: `package vault
import "chain/banker"

var totalDeposited int64

func Withdraw(to address, amount int64) {
	if amount <= 0 {
		panic("bad")
	}
	b := banker.NewBanker(banker.BankerTypeRealmSend)
	b.SendCoins(realmAddr, to, banker.NewCoins(banker.NewCoin("ugnot", amount)))
	totalDeposited -= amount
}
`,
			wantCount: 1,
		},
		{
			name: "AVL Remove after external realm call",
			src: `package vault
import (
	"gno.land/p/demo/avl"
	"gno.land/r/demo/callback"
)

var users *avl.Tree

func Claim(user string) {
	callback.OnClaim(user)
	users.Remove(user)
}
`,
			wantCount: 1,
		},
		{
			name: "Package var increment after external call inside if",
			src: `package vault
import (
	"gno.land/r/demo/notifier"
)

var claimCount int

func Claim(notify bool) {
	if notify {
		notifier.Ping()
	}
	claimCount++
}
`,
			wantCount: 1,
		},
		{
			name: "Mutation inside nested if after SendCoins reported once",
			src: `package vault
import (
	"std"
	"gno.land/p/demo/avl"
)

var balances *avl.Tree

func Withdraw(to std.Address, amount int64, reset bool) {
	if amount <= 0 {
		panic("bad")
	}
	b := std.GetBanker(std.BankerTypeRealmSend)
	b.SendCoins(std.CurrentRealm().Addr(), to, std.NewCoins(std.NewCoin("ugnot", amount)))
	if reset {
		balances.Set(to.String(), 0)
	}
}
`,
			wantCount: 1,
		},
	}

	for _, tc := range vulnerable {
		t.Run("vuln/"+tc.name, func(t *testing.T) {
			findings := vdRunRule(t, rule, "r/demo/vault/vault.gno", tc.src)
			if len(findings) != tc.wantCount {
				t.Fatalf("expected %d AEG006 finding(s), got %d: %+v", tc.wantCount, len(findings), findings)
			}
			for _, f := range findings {
				if f.RuleID != "AEG006" {
					t.Errorf("expected RuleID AEG006, got %s", f.RuleID)
				}
			}
		})
	}

	safe := []struct {
		name string
		path string
		src  string
	}{
		{
			name: "CEI compliant: state updated before SendCoins",
			path: "r/demo/vault/vault.gno",
			src: `package vault
import (
	"std"
	"gno.land/p/demo/avl"
)

var balances *avl.Tree
var totalDeposited int64

func Withdraw(to std.Address, amount int64) {
	if amount <= 0 {
		panic("bad")
	}
	balances.Set(to.String(), 0)
	totalDeposited -= amount
	b := std.GetBanker(std.BankerTypeRealmSend)
	b.SendCoins(std.CurrentRealm().Addr(), to, std.NewCoins(std.NewCoin("ugnot", amount)))
}
`,
		},
		{
			name: "CEI compliant: state updated before external realm call",
			path: "r/demo/vault/vault.gno",
			src: `package vault
import (
	"gno.land/p/demo/avl"
	"gno.land/r/demo/callback"
)

var users *avl.Tree

func Claim(user string) {
	users.Remove(user)
	callback.OnClaim(user)
}
`,
		},
		{
			name: "Mutually exclusive if/else branches",
			path: "r/demo/vault/vault.gno",
			src: `package vault
import (
	"gno.land/p/demo/avl"
	"gno.land/r/demo/callback"
)

var users *avl.Tree

func Handle(external bool, user string) {
	if external {
		callback.OnClaim(user)
	} else {
		users.Set(user, true)
	}
}
`,
		},
		{
			name: "External call in early-return branch before mutation",
			path: "r/demo/vault/vault.gno",
			src: `package vault
import (
	"gno.land/p/demo/avl"
	"gno.land/r/demo/callback"
)

var users *avl.Tree

func Handle(skip bool, user string) {
	if skip {
		callback.OnSkip(user)
		return
	}
	users.Set(user, true)
}
`,
		},
		{
			name: "Pure package (gno.land/p/) call before mutation is safe",
			path: "r/demo/vault/vault.gno",
			src: `package vault
import (
	"gno.land/p/demo/avl"
	"gno.land/p/demo/ufmt"
)

var lastMsg string

func Log(user string) {
	msg := ufmt.Sprintf("hi %s", user)
	lastMsg = msg
}
`,
		},
		{
			name: "Non-realm package file is skipped",
			path: "p/demo/lib/lib.gno",
			src: `package lib
import "gno.land/r/demo/other"

var count int

func Do() {
	other.Call()
	count++
}
`,
		},
		{
			name: "Only local variable mutated after SendCoins",
			path: "r/demo/vault/vault.gno",
			src: `package vault
import "std"

var total int64

func Withdraw(to std.Address, amount int64) int64 {
	if amount <= 0 {
		panic("bad")
	}
	b := std.GetBanker(std.BankerTypeRealmSend)
	b.SendCoins(std.CurrentRealm().Addr(), to, std.NewCoins(std.NewCoin("ugnot", amount)))
	localCounter := 0
	localCounter++
	return int64(localCounter)
}
`,
		},
	}

	for _, tc := range safe {
		t.Run("safe/"+tc.name, func(t *testing.T) {
			findings := vdRunRule(t, rule, tc.path, tc.src)
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
			}
		})
	}

	t.Run("vuln/cross_file_payout_helper_before_balances_set", func(t *testing.T) {
		eng := analyzer.NewEngine([]analyzer.Rule{rule})
		res := eng.AnalyzeFiles("r/demo/vault", map[string][]byte{
			"r/demo/vault/payout.gno": []byte(`package vault

import "std"

func payout(to std.Address, amount int64) {
	b := std.GetBanker(std.BankerTypeRealmSend)
	b.SendCoins(std.CurrentRealm().Addr(), to, std.NewCoins(std.NewCoin("ugnot", amount)))
}
`),
			"r/demo/vault/state.gno": []byte(`package vault

import "gno.land/p/demo/avl"

var balances *avl.Tree
`),
			"r/demo/vault/vault.gno": []byte(`package vault

import "std"

func Withdraw(to std.Address, amount int64) {
	if amount <= 0 {
		panic("bad amount")
	}
	payout(to, amount)
	balances.Set(to.String(), 0)
}
`),
		}, analyzer.Options{})
		if len(res.ParseErrors) > 0 {
			t.Fatalf("unexpected parse errors: %+v", res.ParseErrors)
		}
		if len(res.Findings) != 1 {
			t.Fatalf("expected 1 AEG006 finding for cross-file reentrancy, got %d: %+v", len(res.Findings), res.Findings)
		}
		if res.Findings[0].RuleID != "AEG006" || res.Findings[0].File != "r/demo/vault/vault.gno" {
			t.Errorf("unexpected finding: %+v", res.Findings[0])
		}
	})

	t.Run("vuln/cross_file_external_realm_helper_before_state_mutator_helper", func(t *testing.T) {
		eng := analyzer.NewEngine([]analyzer.Rule{rule})
		res := eng.AnalyzeFiles("r/demo/vault", map[string][]byte{
			"r/demo/vault/hooks.gno": []byte(`package vault

import "gno.land/r/demo/callback"

func notifyClaim(user string) {
	callback.OnClaim(user)
}
`),
			"r/demo/vault/store.gno": []byte(`package vault

import "gno.land/p/demo/avl"

var balances *avl.Tree

func clearBalance(user string) {
	balances.Remove(user)
}
`),
			"r/demo/vault/vault.gno": []byte(`package vault

func Claim(user string) {
	notifyClaim(user)
	clearBalance(user)
}
`),
		}, analyzer.Options{})
		if len(res.ParseErrors) > 0 {
			t.Fatalf("unexpected parse errors: %+v", res.ParseErrors)
		}
		if len(res.Findings) != 1 {
			t.Fatalf("expected 1 AEG006 finding for helper-to-helper reentrancy, got %d: %+v", len(res.Findings), res.Findings)
		}
		if res.Findings[0].RuleID != "AEG006" || res.Findings[0].File != "r/demo/vault/vault.gno" {
			t.Errorf("unexpected finding: %+v", res.Findings[0])
		}
	})

	t.Run("safe/cross_file_cei_compliant_order", func(t *testing.T) {
		eng := analyzer.NewEngine([]analyzer.Rule{rule})
		res := eng.AnalyzeFiles("r/demo/vault", map[string][]byte{
			"r/demo/vault/payout.gno": []byte(`package vault

import "std"

func payout(to std.Address, amount int64) {
	b := std.GetBanker(std.BankerTypeRealmSend)
	b.SendCoins(std.CurrentRealm().Addr(), to, std.NewCoins(std.NewCoin("ugnot", amount)))
}
`),
			"r/demo/vault/store.gno": []byte(`package vault

import "gno.land/p/demo/avl"

var balances *avl.Tree

func clearBalance(user string) {
	balances.Remove(user)
}
`),
			"r/demo/vault/vault.gno": []byte(`package vault

import "std"

func Withdraw(to std.Address, amount int64) {
	if amount <= 0 {
		panic("bad amount")
	}
	clearBalance(to.String())
	payout(to, amount)
}
`),
		}, analyzer.Options{})
		if len(res.ParseErrors) > 0 {
			t.Fatalf("unexpected parse errors: %+v", res.ParseErrors)
		}
		if len(res.Findings) != 0 {
			t.Fatalf("expected 0 AEG006 findings for CEI-compliant cross-file calls, got %d: %+v", len(res.Findings), res.Findings)
		}
	})
}

func TestValueDoS_GNO007(t *testing.T) {
	rule := gno007Rule{}

	vulnerable := []struct {
		name string
		src  string
	}{
		{
			name: "Unbounded Iterate returning only false",
			src: `package board
import "gno.land/p/demo/avl"

var posts *avl.Tree

func ListAll() string {
	out := ""
	posts.Iterate("", "", func(key string, value any) bool {
		out += key + "\n"
		return false
	})
	return out
}
`,
		},
		{
			name: "Unbounded ReverseIterate returning only false",
			src: `package board
import "gno.land/p/demo/avl"

var posts *avl.Tree

func ListReverse() []string {
	var keys []string
	posts.ReverseIterate("", "", func(key string, value any) bool {
		keys = append(keys, key)
		return false
	})
	return keys
}
`,
		},
		{
			name: "Unbounded IterateByOffset returning only false",
			src: `package board
import "gno.land/p/demo/avl"

var posts *avl.Tree

func Dump() int {
	n := 0
	posts.IterateByOffset(0, posts.Size(), func(key string, value any) bool {
		n++
		return false
	})
	return n
}
`,
		},
		{
			name: "Unbounded Iterate inside Render",
			src: `package board
import "gno.land/p/demo/avl"

var posts *avl.Tree

func Render(path string) string {
	out := ""
	posts.Iterate("", "", func(key string, value any) bool {
		out += key
		return false
	})
	return out
}
`,
		},
		{
			name: "Nested closure returns true but outer callback always returns false",
			src: `package board
import "gno.land/p/demo/avl"

var posts *avl.Tree

func ListAll() {
	posts.Iterate("", "", func(key string, value any) bool {
		check := func() bool { return true }
		_ = check()
		return false
	})
}
`,
		},
		{
			name: "Named same-file callback always returns false",
			src: `package board
import "gno.land/p/demo/avl"

var posts *avl.Tree

func collect(key string, value any) bool {
	return false
}

func ListAll() {
	posts.Iterate("", "", collect)
}
`,
		},
	}

	for _, tc := range vulnerable {
		t.Run("vuln/"+tc.name, func(t *testing.T) {
			findings := vdRunRule(t, rule, "r/demo/board/board.gno", tc.src)
			if len(findings) == 0 {
				t.Fatalf("expected AEG007 finding, got 0")
			}
			for _, f := range findings {
				if f.RuleID != "AEG007" {
					t.Errorf("expected RuleID AEG007, got %s", f.RuleID)
				}
			}
		})
	}

	safe := []struct {
		name string
		src  string
	}{
		{
			name: "Bounded Iterate returning true at limit",
			src: `package board
import "gno.land/p/demo/avl"

var posts *avl.Tree

func Render(path string) string {
	out := ""
	count := 0
	posts.Iterate("", "", func(key string, value any) bool {
		if count >= 20 {
			return true
		}
		out += key + "\n"
		count++
		return false
	})
	return out
}
`,
		},
		{
			name: "Bounded ReverseIterate returning boolean expression",
			src: `package board
import "gno.land/p/demo/avl"

var posts *avl.Tree

func Recent(limit int) []string {
	var keys []string
	posts.ReverseIterate("", "", func(key string, value any) bool {
		keys = append(keys, key)
		return len(keys) >= limit
	})
	return keys
}
`,
		},
		{
			name: "Bounded IterateByOffset returning true at page size",
			src: `package board
import "gno.land/p/demo/avl"

var posts *avl.Tree

func Page(offset, pageSize int) []string {
	var keys []string
	posts.IterateByOffset(offset, pageSize, func(key string, value any) bool {
		if len(keys) >= pageSize {
			return true
		}
		keys = append(keys, key)
		return false
	})
	return keys
}
`,
		},
	}

	for _, tc := range safe {
		t.Run("safe/"+tc.name, func(t *testing.T) {
			findings := vdRunRule(t, rule, "r/demo/board/board.gno", tc.src)
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
			}
		})
	}
}

func TestValueDoS_GNO008(t *testing.T) {
	rule := gno008Rule{}

	vulnerable := []struct {
		name      string
		src       string
		wantCount int
	}{
		{
			name: "Explicit panic inside Render",
			src: `package blog

func Render(path string) string {
	if path == "" {
		panic("missing path")
	}
	return "# Blog"
}
`,
			wantCount: 1,
		},
		{
			name: "Package-level variable increment inside Render",
			src: `package blog

var viewCount int

func Render(path string) string {
	viewCount++
	return "# Blog"
}
`,
			wantCount: 1,
		},
		{
			name: "Package-level variable assignment inside Render",
			src: `package blog

var lastPath string

func Render(path string) string {
	lastPath = path
	return "# Blog"
}
`,
			wantCount: 1,
		},
		{
			name: "AVL tree Set and Remove inside Render",
			src: `package blog
import "gno.land/p/demo/avl"

var cache *avl.Tree

func Render(path string) string {
	cache.Set(path, true)
	cache.Remove("old")
	return "# Blog"
}
`,
			wantCount: 2,
		},
		{
			name: "SendCoins inside Render",
			src: `package blog
import "std"

func Render(path string) string {
	b := std.GetBanker(std.BankerTypeRealmSend)
	b.SendCoins(std.CurrentRealm().Addr(), std.OriginCaller(), std.NewCoins(std.NewCoin("ugnot", 1)))
	return "# Blog"
}
`,
			wantCount: 1,
		},
	}

	for _, tc := range vulnerable {
		t.Run("vuln/"+tc.name, func(t *testing.T) {
			findings := vdRunRule(t, rule, "r/demo/blog/blog.gno", tc.src)
			if len(findings) != tc.wantCount {
				t.Fatalf("expected %d AEG008 finding(s), got %d: %+v", tc.wantCount, len(findings), findings)
			}
			for _, f := range findings {
				if f.RuleID != "AEG008" {
					t.Errorf("expected RuleID AEG008, got %s", f.RuleID)
				}
			}
		})
	}

	safe := []struct {
		name string
		src  string
	}{
		{
			name: "Read-only Render returning error markdown and mutating only locals",
			src: `package blog
import "gno.land/p/demo/avl"

var posts *avl.Tree

func Render(path string) string {
	if path == "" {
		return "Error: path required"
	}
	v, ok := posts.Get(path)
	if !ok {
		return "404: post not found"
	}
	out := "# Post\n"
	out += v.(string)
	localSeen := map[string]bool{}
	localSeen[path] = true
	return out
}
`,
		},
		{
			name: "Panic and state mutation in non-Render function",
			src: `package blog
import "gno.land/p/demo/avl"

var posts *avl.Tree
var count int

func CreatePost(title string) {
	if title == "" {
		panic("empty title")
	}
	posts.Set(title, true)
	count++
}
`,
		},
	}

	for _, tc := range safe {
		t.Run("safe/"+tc.name, func(t *testing.T) {
			findings := vdRunRule(t, rule, "r/demo/blog/blog.gno", tc.src)
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
			}
		})
	}
}
