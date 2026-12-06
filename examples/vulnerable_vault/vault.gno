// Sample intentionally vulnerable Gno realm for testing aegis.
// Run: aegis scan -score ./examples/vulnerable_vault
package vault

import (
	"chain/banker"
	"chain/runtime"
	"strconv"

	"gno.land/p/nt/avl/v0"
)

// AEG004: hardcoded Bech32 address
var admin = address("g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5")
var balances = avl.NewTree()
var totalDeposited int64
var notes = map[string]string{}

// AEG001: exported state-mutating function with no caller check
// AEG005: OriginSend() indexed without checking length, denom, or positive amount
func Deposit(cur realm) {
	sent := banker.OriginSend()
	amt := sent[0].Amount
	totalDeposited += amt
}

// AEG003: OriginCaller() used for authorization (tx.origin phishing)
func SetAdmin(cur realm, next address) {
	if runtime.OriginCaller() != admin {
		panic("not admin")
	}
	admin = next
}

// AEG006: state updated after SendCoins (reentrancy / CEI violation)
func Withdraw(cur realm, amount int64) {
	caller := cur.Previous().Address()
	if amount <= 0 {
		panic("invalid amount")
	}
	b := banker.NewBanker(banker.BankerTypeRealmSend)
	b.SendCoins(runtime.CurrentRealm().Address(), caller, banker.Coins{banker.NewCoin("ugnot", amount)})
	totalDeposited -= amount
}

// AEG009 + AEG010 + AEG011: ignored parse error, non-deterministic map iteration, float64 math
func ComputeFee(raw string) float64 {
	n, _ := strconv.Atoi(raw)
	out := 0.0
	for _, v := range notes {
		out += float64(len(v))
	}
	return float64(n) * 0.025 + out
}

// AEG007 + AEG008: unbounded avl.Tree iteration and panic inside Render
func Render(path string) string {
	if path == "boom" {
		panic("render crash")
	}
	res := "# Vault\n"
	balances.Iterate("", "", func(k string, v any) bool {
		res += k + "\n"
		return false
	})
	return res
}
