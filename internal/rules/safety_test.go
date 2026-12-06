package rules

import (
	"testing"

	"github.com/elangrr/aegis/internal/analyzer"
)

func runSafetyRule(t *testing.T, ruleID, path, src string) []analyzer.Finding {
	t.Helper()
	var target analyzer.Rule
	for _, r := range SafetyRules() {
		if r.Meta().ID == ruleID {
			target = r
			break
		}
	}
	if target == nil {
		t.Fatalf("rule %s not found in SafetyRules()", ruleID)
	}
	ctx, err := analyzer.ParseSource(path, []byte(src))
	if err != nil {
		t.Fatalf("ParseSource(%s) failed: %v", path, err)
	}
	return target.Check(ctx)
}

func TestSafetyRulesMetadata(t *testing.T) {
	rules := SafetyRules()
	if len(rules) != 6 {
		t.Fatalf("expected 6 safety rules, got %d", len(rules))
	}

	want := map[string]struct {
		severity analyzer.Severity
		category string
	}{
		"AEG009": {analyzer.SeverityMedium, "error-handling"},
		"AEG010": {analyzer.SeverityHigh, "determinism"},
		"AEG011": {analyzer.SeverityMedium, "determinism"},
		"AEG012": {analyzer.SeverityMedium, "reliability"},
		"AEG013": {analyzer.SeverityHigh, "randomness"},
		"AEG014": {analyzer.SeverityHigh, "arithmetic"},
	}

	for _, r := range rules {
		m := r.Meta()
		exp, ok := want[m.ID]
		if !ok {
			t.Errorf("unexpected rule ID %q", m.ID)
			continue
		}
		if m.Severity != exp.severity {
			t.Errorf("%s: severity = %q, want %q", m.ID, m.Severity, exp.severity)
		}
		if m.Category != exp.category {
			t.Errorf("%s: category = %q, want %q", m.ID, m.Category, exp.category)
		}
		if m.Title == "" || m.Description == "" || m.Suggestion == "" {
			t.Errorf("%s: metadata fields must be non-empty", m.ID)
		}
	}
}

func TestSafetyGNO009IgnoredError(t *testing.T) {
	vulnerableCases := []struct {
		name string
		src  string
	}{
		{
			name: "strconv.Atoi ignored error",
			src: `package vault
import "strconv"
func Parse(s string) int {
	v, _ := strconv.Atoi(s)
	return v
}`,
		},
		{
			name: "strconv.ParseInt ignored error",
			src: `package vault
import "strconv"
func Parse(s string) int64 {
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}`,
		},
		{
			name: "json.Unmarshal ignored error",
			src: `package vault
import "encoding/json"
func Load(b []byte, dst any) {
	_ = json.Unmarshal(b, dst)
}`,
		},
		{
			name: "json.Marshal ignored error",
			src: `package vault
import "encoding/json"
func Dump(v any) []byte {
	out, _ := json.Marshal(v)
	return out
}`,
		},
		{
			name: "Transfer ignored error",
			src: `package vault
func Payout(tok Token, to string, amt int64) {
	_ = tok.Transfer(to, amt)
}`,
		},
		{
			name: "SendCoins ignored error",
			src: `package vault
func Payout(b Banker, from, to string, c Coins) {
	_ = b.SendCoins(from, to, c)
}`,
		},
		{
			name: "Prefix Parse/Decode/Validate/Verify ignored",
			src: `package vault
func Process(s string, sig []byte) {
	_, _ = ParseCoins(s)
	_, _ = DecodeAddress(s)
	_ = ValidateOrder(s)
	_ = VerifyProof(sig)
}`,
		},
		{
			name: "Mint Burn Approve TransferFrom ignored",
			src: `package vault
func Manage(tok Token, from, to string, amt int64) {
	_ = tok.TransferFrom(from, to, amt)
	_ = tok.Approve(to, amt)
	_ = tok.Mint(to, amt)
	_ = tok.Burn(from, amt)
}`,
		},
	}

	for _, tc := range vulnerableCases {
		t.Run("vuln/"+tc.name, func(t *testing.T) {
			findings := runSafetyRule(t, "AEG009", "r/demo/vault/vault.gno", tc.src)
			if len(findings) == 0 {
				t.Fatalf("expected AEG009 finding, got 0")
			}
			for _, f := range findings {
				if f.RuleID != "AEG009" {
					t.Errorf("got rule %s, want AEG009", f.RuleID)
				}
			}
		})
	}

	safeCases := []struct {
		name string
		src  string
	}{
		{
			name: "error properly checked",
			src: `package vault
import "strconv"
func Parse(s string) int {
	v, err := strconv.Atoi(s)
	if err != nil {
		panic(err)
	}
	return v
}`,
		},
		{
			name: "value discarded but error captured",
			src: `package vault
import "strconv"
func IsInt(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}`,
		},
		{
			name: "ufmt.Sprintf does not return error",
			src: `package vault
import "gno.land/p/demo/ufmt"
func Format(name string) {
	_ = ufmt.Sprintf("hello %s", name)
}`,
		},
		{
			name: "Transfer error handled in if",
			src: `package vault
func Payout(tok Token, to string, amt int64) {
	if err := tok.Transfer(to, amt); err != nil {
		panic(err)
	}
}`,
		},
	}

	for _, tc := range safeCases {
		t.Run("safe/"+tc.name, func(t *testing.T) {
			findings := runSafetyRule(t, "AEG009", "r/demo/vault/vault.gno", tc.src)
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
			}
		})
	}
}

func TestSafetyGNO010MapIteration(t *testing.T) {
	vulnerableCases := []struct {
		name string
		src  string
	}{
		{
			name: "package-level map iterated to build output",
			src: `package vault
var balances = map[string]int64{}

func Render() string {
	out := ""
	for k, v := range balances {
		out += k
		_ = v
	}
	return out
}`,
		},
		{
			name: "local make(map) iterated calling external func",
			src: `package vault
func Distribute() {
	m := make(map[string]int64)
	for k := range m {
		payout(k)
	}
}`,
		},
		{
			name: "parameter map iterated without sorting",
			src: `package vault
func Apply(updates map[string]int64) {
	for k, v := range updates {
		setBalance(k, v)
	}
}`,
		},
		{
			name: "collect keys without sorting",
			src: `package vault
var balances = map[string]int64{}

func Keys() []string {
	var keys []string
	for k := range balances {
		keys = append(keys, k)
	}
	return keys
}`,
		},
	}

	for _, tc := range vulnerableCases {
		t.Run("vuln/"+tc.name, func(t *testing.T) {
			findings := runSafetyRule(t, "AEG010", "r/demo/vault/vault.gno", tc.src)
			if len(findings) == 0 {
				t.Fatalf("expected AEG010 finding, got 0")
			}
			for _, f := range findings {
				if f.RuleID != "AEG010" {
					t.Errorf("got rule %s, want AEG010", f.RuleID)
				}
			}
		})
	}

	safeCases := []struct {
		name string
		src  string
	}{
		{
			name: "collect keys then sort.Strings",
			src: `package vault
import "sort"

var balances = map[string]int64{}

func Render() string {
	keys := make([]string, 0, len(balances))
	for k := range balances {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := ""
	for _, k := range keys {
		out += k
	}
	return out
}`,
		},
		{
			name: "collect keys then sort.Slice",
			src: `package vault
import "sort"

func Ordered(m map[string]int64) []string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}`,
		},
		{
			name: "iterating over a slice",
			src: `package vault
var items = []string{"a", "b"}

func Render() string {
	out := ""
	for _, item := range items {
		out += item
	}
	return out
}`,
		},
	}

	for _, tc := range safeCases {
		t.Run("safe/"+tc.name, func(t *testing.T) {
			findings := runSafetyRule(t, "AEG010", "r/demo/vault/vault.gno", tc.src)
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
			}
		})
	}
}

func TestSafetyGNO011FloatUsage(t *testing.T) {
	vulnerableCases := []struct {
		name string
		src  string
	}{
		{
			name: "float64 variable declaration",
			src: `package vault
var feeRate float64 = 0.03
`,
		},
		{
			name: "float32 function parameter",
			src: `package vault
func CalcFee(rate float32) int64 {
	return int64(rate)
}`,
		},
		{
			name: "float64 conversion",
			src: `package vault
func Ratio(a, b int64) int64 {
	r := float64(a) / float64(b)
	return int64(r)
}`,
		},
		{
			name: "float literal in arithmetic",
			src: `package vault
func ApplyFee(amount int64) int64 {
	return int64(amount * 1.05)
}`,
		},
		{
			name: "slice of float64",
			src: `package vault
func Weights() {
	w := make([]float64, 5)
	_ = w
}`,
		},
	}

	for _, tc := range vulnerableCases {
		t.Run("vuln/"+tc.name, func(t *testing.T) {
			findings := runSafetyRule(t, "AEG011", "r/demo/vault/vault.gno", tc.src)
			if len(findings) == 0 {
				t.Fatalf("expected AEG011 finding, got 0")
			}
			for _, f := range findings {
				if f.RuleID != "AEG011" {
					t.Errorf("got rule %s, want AEG011", f.RuleID)
				}
			}
		})
	}

	safeCases := []struct {
		name string
		path string
		src  string
	}{
		{
			name: "fixed-point integer arithmetic",
			path: "r/demo/vault/vault.gno",
			src: `package vault
const feeBps int64 = 300

func CalcFee(amount int64) int64 {
	return amount * feeBps / 10000
}`,
		},
		{
			name: "float allowed in test file",
			path: "r/demo/vault/vault_test.gno",
			src: `package vault
import "testing"

func TestApprox(t *testing.T) {
	var got float64 = float64(10) * 1.5
	_ = got
}`,
		},
	}

	for _, tc := range safeCases {
		t.Run("safe/"+tc.name, func(t *testing.T) {
			findings := runSafetyRule(t, "AEG011", tc.path, tc.src)
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
			}
		})
	}
}

func TestSafetyGNO012UnsafeInit(t *testing.T) {
	vulnerableCases := []struct {
		name string
		src  string
	}{
		{
			name: "init calling panic",
			src: `package vault
func init() {
	if !configured() {
		panic("not configured")
	}
}`,
		},
		{
			name: "init calling SendCoins",
			src: `package vault
import "chain/banker"

func init() {
	b := banker.NewBanker(banker.BankerTypeRealmSend)
	b.SendCoins(from, to, coins)
}`,
		},
		{
			name: "init calling external realm",
			src: `package vault
import "gno.land/r/demo/registry"

func init() {
	registry.Register("vault")
}`,
		},
	}

	for _, tc := range vulnerableCases {
		t.Run("vuln/"+tc.name, func(t *testing.T) {
			findings := runSafetyRule(t, "AEG012", "r/demo/vault/vault.gno", tc.src)
			if len(findings) == 0 {
				t.Fatalf("expected AEG012 finding, got 0")
			}
			for _, f := range findings {
				if f.RuleID != "AEG012" {
					t.Errorf("got rule %s, want AEG012", f.RuleID)
				}
			}
		})
	}

	safeCases := []struct {
		name string
		src  string
	}{
		{
			name: "init initializing local avl tree from p package",
			src: `package vault
import "gno.land/p/demo/avl"

var tree *avl.Tree

func init() {
	tree = avl.NewTree()
}`,
		},
		{
			name: "panic and SendCoins outside init",
			src: `package vault
import (
	"chain/banker"
	"gno.land/r/demo/registry"
)

func Setup() {
	if !ready {
		panic("not ready")
	}
	b := banker.NewBanker(banker.BankerTypeRealmSend)
	b.SendCoins(from, to, coins)
	registry.Register("vault")
}`,
		},
	}

	for _, tc := range safeCases {
		t.Run("safe/"+tc.name, func(t *testing.T) {
			findings := runSafetyRule(t, "AEG012", "r/demo/vault/vault.gno", tc.src)
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
			}
		})
	}
}

func TestSafetyGNO013WeakRandomness(t *testing.T) {
	vulnerableCases := []struct {
		name string
		src  string
	}{
		{
			name: "time.Now().Unix() modulo",
			src: `package game
import "time"

func Pick(n int64) int64 {
	return time.Now().Unix() % n
}`,
		},
		{
			name: "runtime.ChainHeight() modulo",
			src: `package game
import "chain/runtime"

func Pick(n int64) int64 {
	return runtime.ChainHeight() % n
}`,
		},
		{
			name: "std.GetHeight() passed to rand.NewSource",
			src: `package game
import (
	"math/rand"
	"std"
)

func Pick(n int) int {
	r := rand.New(rand.NewSource(std.GetHeight()))
	return r.Intn(n)
}`,
		},
		{
			name: "tainted variable from time.Now() passed to rand.Seed",
			src: `package game
import (
	"math/rand"
	"time"
)

func Pick(n int) int {
	ts := time.Now().UnixNano()
	rand.Seed(ts)
	return rand.Intn(n)
}`,
		},
		{
			name: "std.ChainHeight() inside DrawWinner function",
			src: `package game
import "std"

func DrawWinner(players []string) string {
	h := std.ChainHeight()
	return players[int(h)]
}`,
		},
		{
			name: "time.Now() inside RollDice function",
			src: `package game
import "time"

func RollDice() int64 {
	return time.Now().Unix()
}`,
		},
	}

	for _, tc := range vulnerableCases {
		t.Run("vuln/"+tc.name, func(t *testing.T) {
			findings := runSafetyRule(t, "AEG013", "r/demo/game/game.gno", tc.src)
			if len(findings) == 0 {
				t.Fatalf("expected AEG013 finding, got 0")
			}
			for _, f := range findings {
				if f.RuleID != "AEG013" {
					t.Errorf("got rule %s, want AEG013", f.RuleID)
				}
			}
		})
	}

	safeCases := []struct {
		name string
		src  string
	}{
		{
			name: "time.Now() for deadline check",
			src: `package vault
import "time"

func Withdraw(deadline time.Time) {
	if time.Now().Before(deadline) {
		panic("locked")
	}
}`,
		},
		{
			name: "runtime.ChainHeight() for timelock",
			src: `package vault
import "chain/runtime"

func Unlock(target int64) {
	if runtime.ChainHeight() < target {
		panic("too early")
	}
}`,
		},
		{
			name: "modulo on regular counter",
			src: `package vault
func Bucket(counter, buckets int64) int64 {
	return counter % buckets
}`,
		},
	}

	for _, tc := range safeCases {
		t.Run("safe/"+tc.name, func(t *testing.T) {
			findings := runSafetyRule(t, "AEG013", "r/demo/vault/vault.gno", tc.src)
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
			}
		})
	}
}

func TestSafetyGNO014UncheckedIntConv(t *testing.T) {
	vulnerableCases := []struct {
		name string
		src  string
	}{
		{
			name: "uint64(amount) without bounds check",
			src: `package vault
func Deposit(amount int64) uint64 {
	return uint64(amount)
}`,
		},
		{
			name: "int32(txFee) without bounds check",
			src: `package vault
func Charge(txFee int64) int32 {
	return int32(txFee)
}`,
		},
		{
			name: "uint64(coin.Amount) selector without bounds check",
			src: `package vault
type Coin struct { Amount int64 }

func Credit(coin Coin) uint64 {
	return uint64(coin.Amount)
}`,
		},
		{
			name: "int64(userBalance) and uint32(highestBid) without bounds check",
			src: `package vault
func Settle(userBalance uint64, highestBid int64) (int64, uint32) {
	return int64(userBalance), uint32(highestBid)
}`,
		},
		{
			name: "int(reward) and uint64(stake) without bounds check",
			src: `package vault
func Claim(reward int64, stake int64) (int, uint64) {
	return int(reward), uint64(stake)
}`,
		},
	}

	for _, tc := range vulnerableCases {
		t.Run("vuln/"+tc.name, func(t *testing.T) {
			findings := runSafetyRule(t, "AEG014", "r/demo/vault/vault.gno", tc.src)
			if len(findings) == 0 {
				t.Fatalf("expected AEG014 finding, got 0")
			}
			for _, f := range findings {
				if f.RuleID != "AEG014" {
					t.Errorf("got rule %s, want AEG014", f.RuleID)
				}
			}
		})
	}

	safeCases := []struct {
		name string
		src  string
	}{
		{
			name: "checked with < 0 before conversion",
			src: `package vault
func Deposit(amount int64) uint64 {
	if amount < 0 {
		panic("negative amount")
	}
	return uint64(amount)
}`,
		},
		{
			name: "checked with >= 0 on selector",
			src: `package vault
type Coin struct { Amount int64 }

func Credit(coin Coin) uint64 {
	if coin.Amount >= 0 {
		return uint64(coin.Amount)
	}
	return 0
}`,
		},
		{
			name: "checked with 0 < userBalance",
			src: `package vault
func Withdraw(userBalance int64) uint64 {
	if 0 < userBalance {
		return uint64(userBalance)
	}
	return 0
}`,
		},
		{
			name: "checked with <= 0",
			src: `package vault
func Charge(txFee int64) int32 {
	if txFee <= 0 {
		return 0
	}
	return int32(txFee)
}`,
		},
		{
			name: "non-amount identifier conversion",
			src: `package vault
func PageOffset(index int64, count int) (uint64, int64) {
	return uint64(index), int64(count)
}`,
		},
	}

	for _, tc := range safeCases {
		t.Run("safe/"+tc.name, func(t *testing.T) {
			findings := runSafetyRule(t, "AEG014", "r/demo/vault/vault.gno", tc.src)
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
			}
		})
	}
}
