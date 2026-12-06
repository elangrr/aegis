// Sample clean Gno 0.9 realm for testing aegis (expected: 0 findings, Score 100/100, Grade A).
// Run: aegis scan -score ./examples/safe_vault
package vault

import (
	"chain"
	"chain/banker"
	"chain/runtime"

	"gno.land/p/nt/avl/v0"
	"gno.land/p/nt/ufmt/v0"
)

var (
	balances       = avl.NewTree()
	totalDeposited int64
)

const maxRenderRows = 25

func Deposit(cur realm) {
	caller := cur.Previous().Address()
	sent := banker.OriginSend()
	if len(sent) != 1 || sent[0].Denom != "ugnot" || sent[0].Amount <= 0 {
		panic("send a single positive ugnot coin")
	}

	amount := sent[0].Amount
	var prev int64
	if raw, ok := balances.Get(caller.String()); ok {
		prev = raw.(int64)
	}
	balances.Set(caller.String(), prev+amount)
	totalDeposited += amount
	chain.Emit("Deposited", "caller", caller.String())
}

func Withdraw(cur realm, amount int64) {
	caller := cur.Previous().Address()
	if amount <= 0 {
		panic("amount must be positive")
	}
	raw, ok := balances.Get(caller.String())
	if !ok {
		panic("no balance")
	}
	prev := raw.(int64)
	if prev < amount {
		panic("insufficient balance")
	}

	// Checks-Effects-Interactions: update state before transferring coins.
	balances.Set(caller.String(), prev-amount)
	totalDeposited -= amount

	b := banker.NewBanker(banker.BankerTypeRealmSend)
	b.SendCoins(
		runtime.CurrentRealm().Address(),
		caller,
		chain.Coins{chain.NewCoin("ugnot", amount)},
	)
}

func Render(path string) string {
	out := ufmt.Sprintf("# Safe Vault\n\nTotal deposited: %d ugnot\n", totalDeposited)
	count := 0
	balances.Iterate("", "", func(k string, v any) bool {
		if count >= maxRenderRows {
			return true
		}
		out += ufmt.Sprintf("- %s: %d ugnot\n", k, v.(int64))
		count++
		return false
	})
	return out
}
