# aegis

Static security analyzer, live Onyx Security Explorer, and on-chain audit registry for Gno smart contracts (`.gno` realms and packages).

Deployed Gno realm code is immutable. `aegis` catches access-control, reentrancy, DoS, and determinism bugs before you deploy, audits live deployed realms over read-only RPC, and generates key-free audit attestations for the on-chain Aegis Registry realm (`gno.land/r/g1llc3lq3zmjtjdk29dk52munrzxt5ne746cl7r8/aegis`).

Try the browser-only WASM explorer live on GitHub Pages (zero install): [https://elangrr.github.io/aegis/](https://elangrr.github.io/aegis/).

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

## Updating

Update the CLI binary:

```bash
# Installed via Go
go install github.com/elangrr/aegis/cmd/aegis@latest

# Or from a local git clone
cd aegis && git pull && go build -o /usr/local/bin/aegis ./cmd/aegis
```

Restart the background server after updating:

```bash
# Detached mode
aegis server -stop && aegis server -tailscale -workspace ~/realms -d

# Systemd service
sudo systemctl restart aegis
```

On-chain realm updates: deployed Gno realm code is immutable at its path. Publish code changes to a new versioned path (such as `gno.land/r/g1llc3lq3zmjtjdk29dk52munrzxt5ne746cl7r8/aegis/v2`) and pass `-registry` to `aegis attest`.

## Commands

| Command | Purpose |
| --- | --- |
| `aegis scan [flags] [path]` | Analyze local `.gno` files or a live realm (`-realm`). Flags: `-score`, `-format text\|json\|sarif`, `-min-severity`, `-fail-on` (default `high`, or `none`), `-rpc`, `-config`, `-include-tests`. |
| `aegis attest [flags] [path]` | Compute canonical SHA-256 source hash, 0-100 score (A-F), ready-to-run `gnokey maketx call`, and Adena `DoContract` payload (`-format text\|json\|adena`). Key-free. |
| `aegis fuzz [flags] [dir]` | Generate and run adversarial Gno VM fuzz cases against exported realm functions (`-max-cases 8`, `-gno-bin`, `-format text\|json`). |
| `aegis mcp [flags]` | Start the stdio JSON-RPC 2.0 MCP server for AI coding agents (`-config`, `-rpc`). |
| `aegis serve` / `aegis server` | Start the embedded Onyx Security Explorer web UI (`-addr 127.0.0.1:47310`, `-tailscale`, `-workspace <dir>`, `-d`/`-detach`, `-stop`, `-status`, `-systemd`, `-rpc`, `-config`). Includes single-finding Fix, Fix All, Undo/Redo, unified Diff Compare, opt-in BYOK AI Deep Review, and read-only server folder browsing when `-workspace` is set. |
| `aegis rules` | Print all 20 built-in rules (`-format text\|json`). |
| `aegis init` | Write a starter `.aegis.toml` in the current directory. |
| `aegis version` | Print version. |

Exit codes for `aegis scan`:
- `0`: scan completed and no finding met or exceeded `-fail-on`
- `1`: at least one finding met or exceeded `-fail-on`, or runtime error
- `2`: invalid CLI flags or arguments

## Rules (`AEG001` to `AEG020`)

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
| `AEG015` | high | access-control | `address` parameter stored in state or passed to coin/token transfers without `IsValid()` or non-empty check. |
| `AEG016` | medium | arithmetic | Integer division before multiplication (`(a / b) * c`), causing precision loss in fee or share math. |
| `AEG017` | medium | security | Raw HTML tags or unescaped dynamic Markdown links inside `Render()`. |
| `AEG018` | medium | dos | Exported function appends to a package-level slice without a `len(...)` cap. |
| `AEG019` | high | realm-crossing | Local variable shadows a `realm`-typed parameter inside a crossing function. |
| `AEG020` | high | value-transfer | GRC20 `Transfer`, `TransferFrom`, `Mint`, `Burn`, or `Approve` called with an unvalidated amount parameter. |

## Dynamic Fuzzing (`aegis fuzz`)

Generate an isolated temporary `*_test.gno` harness for exported realm functions and run adversarial inputs in the local Gno VM:

```bash
aegis fuzz ./examples/vulnerable_vault
aegis fuzz -max-cases 16 -format json ./realm/r/fluxen/aegis
```

## MCP Server (`aegis mcp`)

Expose `aegis` tools to Claude Code, Cursor, or any stdio MCP client:

```json
{
  "mcpServers": {
    "aegis": {
      "command": "aegis",
      "args": ["mcp"]
    }
  }
}
```

## Opt-in BYOK AI Deep Review

The web UI (`aegis serve`) includes a collapsible **AI Deep Review (BYOK)** panel backed by `POST /api/ai/review`. Bring your own key for OpenAI, Anthropic, Gemini, or point to local Ollama to hunt for business-logic bugs alongside static findings. API keys are sent only in the `X-Aegis-AI-Key` header, stay in browser memory only (never stored in `localStorage` or logged on disk), and AI findings never alter the deterministic static score.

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

`realm/r/fluxen/aegis` (deployed at `gno.land/r/g1llc3lq3zmjtjdk29dk52munrzxt5ne746cl7r8/aegis`) stores verified audit attestations in `avl.Tree` (`Publish`, `Endorse`, `Dispute`, `GetLatest`, `Render`).

```bash
# Dry run: runs gno test, aegis self-audit, and prints gnokey addpkg command
./scripts/deploy-onyx.sh

# Broadcast with your local gnokey account (CHAIN_ID defaults to onyx)
KEY_NAME=mykey ./scripts/deploy-onyx.sh --broadcast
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
- `internal/rules`: `AEG001`..`AEG020` implementations and vulnerable/safe test fixtures
- `internal/fetcher`: read-only Tendermint2 `vm/qfile` RPC client
- `internal/attest`: SHA-256 source hasher, 0-100 scorer, `gnokey` and Adena payload builders
- `internal/explorer`: live Onyx realm audit cache and scoreboard
- `internal/fixer`: deterministic auto-fix engine (`AEG001`, `AEG003`, `AEG005`, `AEG006`, `AEG007`, `AEG008`, `AEG009`) and LCS unified diff builder
- `internal/fuzzer`: dynamic Gno VM adversarial fuzzer (`aegis fuzz`)
- `internal/mcp`: zero-dependency stdio JSON-RPC 2.0 MCP server (`aegis mcp`)
- `internal/ai`: opt-in BYOK LLM review client (OpenAI, Anthropic, Gemini, Ollama)
- `internal/web`: embedded offline web UI (`static/index.html`) and JSON API (`/api/scan/source`, `/api/scan/files`, `/api/scan/realm`, `/api/fix`, `/api/ai/review`, `/api/workspace/list`, `/api/workspace/scan`, `/api/explorer`, `/api/explorer/audit`, `/api/attest/payload`, `/api/rules`)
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
