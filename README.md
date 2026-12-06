# aegis

Static security analyzer, live Onyx Security Explorer, and on-chain audit registry for Gno smart contracts (`.gno` realms and packages).

Deployed Gno realm code is immutable. `aegis` catches access-control, reentrancy, DoS, and determinism bugs before you deploy, audits live deployed realms over read-only RPC, and generates key-free audit attestations for the on-chain Aegis Registry realm (`gno.land/r/fluxen/aegis`).

Single Go binary, Go 1.22+, zero external dependencies, never touches private keys.

## Quick start

Install:

```bash
go install github.com/elangrr/aegis/cmd/aegis@latest
```

Or build locally:

```bash
git clone https://github.com/elangrr/aegis.git
cd aegis
go build -o aegis ./cmd/aegis
```

Run your first scan or open the web explorer:

```bash
# Scan the included vulnerable and safe example realms
aegis scan -score ./examples/vulnerable_vault
aegis scan -score ./examples/safe_vault

# Audit any live Onyx testnet realm (accepts full browser URLs or gno.land/r/... paths)
aegis scan -realm -score -rpc https://rpc.onyx.testnets.gno.land:443 \
  https://onyx.testnets.gno.land/r/g1llc3lq3zmjtjdk29dk52munrzxt5ne746cl7r8/mandate

# Start the web UI on 127.0.0.1:47310, detached in the background, or over Tailscale
aegis serve
aegis server -tailscale -workspace ~/realms -d
aegis server -status
aegis server -stop
```

Run as a persistent systemd service:

```bash
aegis serve -tailscale -systemd | sudo tee /etc/systemd/system/aegis.service
sudo systemctl daemon-reload && sudo systemctl enable --now aegis
```

## Commands

| Command | Purpose |
| --- | --- |
| `aegis scan [flags] [path]` | Analyze local `.gno` files or a live realm (`-realm`). Flags: `-score`, `-format text\|json\|sarif`, `-min-severity`, `-fail-on` (default `high`, or `none`), `-rpc`, `-config`, `-include-tests`. |
| `aegis attest [flags] [path]` | Compute canonical SHA-256 source hash, 0-100 score (A-F), ready-to-run `gnokey maketx call`, and Adena `DoContract` payload (`-format text\|json\|adena`). Key-free. |
| `aegis serve` / `aegis server` | Start the embedded Onyx Security Explorer web UI (`-addr 127.0.0.1:47310`, `-tailscale`, `-workspace <dir>`, `-d`/`-detach`, `-stop`, `-status`, `-systemd`, `-rpc`, `-config`). Includes single-finding Fix, Fix All, Undo/Redo, unified Diff Compare, and read-only server folder browsing when `-workspace` is set. |
| `aegis rules` | Print all 14 built-in rules (`-format text\|json`). |
| `aegis init` | Write a starter `.aegis.toml` in the current directory. |
| `aegis version` | Print version. |

Exit codes for `aegis scan`:
- `0`: scan completed and no finding met or exceeded `-fail-on`
- `1`: at least one finding met or exceeded `-fail-on`, or runtime error
- `2`: invalid CLI flags or arguments

## Rules (`AEG001` to `AEG014`)

`aegis` resolves package-wide call graphs across sibling `.gno` files (including Gno 0.9 `cur.Previous()` auth helpers and cross-function reentrancy).

| ID | Severity | Category | What it catches |
| --- | --- | --- | --- |
| `AEG001` | high | access-control | Exported realm function mutates state or moves coins without a caller/origin check. |
| `AEG002` | high | realm-crossing | `cur realm` / `crossing()` misuse (missing param, wrong position, duplicate, non-crossing `PreviousRealm()`). |
| `AEG003` | critical | access-control | `OriginCaller()` used for authorization (`tx.origin` phishing). |
| `AEG004` | medium | access-control | Hardcoded Bech32 `g1...` address in non-test code. |
| `AEG005` | high | value-transfer | `OriginSend()` indexed or read without length, denom, and positive amount checks, or unvalidated `SendCoins()` amount. |
| `AEG006` | critical | reentrancy | State mutation after an external `gno.land/r/...` call or `SendCoins()` transfer. |
| `AEG007` | medium | dos | Unbounded `Iterate()`, `ReverseIterate()`, or `IterateByOffset()` whose callback never returns `true`. |
| `AEG008` | medium | reliability | Explicit `panic()` or state mutation inside `Render()`. |
| `AEG009` | medium | error-handling | Error return discarded with `_` on fallible calls. |
| `AEG010` | high | determinism | `for ... range` over a Go `map` without sorting keys. |
| `AEG011` | medium | determinism | `float32` / `float64` types, conversions, or arithmetic in contract code. |
| `AEG012` | medium | reliability | `panic()`, `SendCoins()`, or external realm call inside `init()`. |
| `AEG013` | high | randomness | Block height or timestamp used as randomness. |
| `AEG014` | high | arithmetic | Unchecked integer narrowing or sign-changing cast on amount/balance expressions. |

## Suppression and configuration

Suppress a finding inline (same line or line above) or per file:

```go
//aegis:ignore AEG001
func PublicMint() { ... }

x := uint64(amount) // aegis:ignore AEG014 -- checked by caller
//aegis:ignore-file AEG011
```

Auto-loaded `.aegis.toml` (see [.aegis.example.toml](.aegis.example.toml)):

```toml
min_severity = "info"
disabled_rules = []
exclude = ["*_filetest.gno", "testdata"]
include_tests = false
rpc_url = "https://rpc.onyx.testnets.gno.land:443"

[severity_overrides]
# AEG009 = "high"
```

## On-chain registry realm

`realm/r/fluxen/aegis` stores verified audit attestations in `avl.Tree` (`Publish`, `Endorse`, `Dispute`, `GetLatest`, `Render`).

```bash
# Dry run: runs gno test, aegis self-audit, and prints gnokey addpkg command
./scripts/deploy-onyx.sh

# Broadcast with your local gnokey account
KEY_NAME=mykey CHAIN_ID=onyx ./scripts/deploy-onyx.sh --broadcast
```

## GitHub Action (SARIF)

```yaml
- uses: elangrr/aegis@main
  with:
    path: ./r
    fail-on: high
    sarif-file: aegis.sarif
```

## Agent and contributor reference

Repository layout (Go stdlib only):
- `cmd/aegis`: CLI entrypoint and flag handling
- `internal/analyzer`: `.gno` AST loader, `PackageContext` call graph, `//aegis:ignore` engine
- `internal/rules`: `AEG001`..`AEG014` implementations and vulnerable/safe test fixtures
- `internal/fetcher`: read-only Tendermint2 `vm/qfile` RPC client
- `internal/attest`: SHA-256 source hasher, 0-100 scorer, `gnokey` and Adena payload builders
- `internal/explorer`: live Onyx realm audit cache and scoreboard
- `internal/fixer`: deterministic auto-fix engine (`AEG001`, `AEG003`, `AEG005`, `AEG006`, `AEG007`, `AEG008`, `AEG009`) and LCS unified diff builder
- `internal/web`: embedded offline web UI (`static/index.html`) and JSON API (`/api/scan/source`, `/api/scan/files`, `/api/scan/realm`, `/api/fix`, `/api/workspace/list`, `/api/workspace/scan`, `/api/explorer`, `/api/explorer/audit`, `/api/attest/payload`, `/api/rules`)
- `internal/report`: text, JSON, and SARIF 2.1.0 formatters
- `examples/`: sample `vulnerable_vault` (Grade F) and `safe_vault` (Grade A) realms for local testing
- `realm/r/fluxen/aegis`: on-chain Gno 0.9 audit registry realm

Test commands:

```bash
go test -race ./...
(cd realm/r/fluxen/aegis && gno test -v .)
aegis scan -score -fail-on info ./realm/r/fluxen/aegis
```

## License

MIT. See [LICENSE](LICENSE).
