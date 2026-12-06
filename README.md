# aegis

`aegis` is a static security analyzer for Gno smart contracts (`.gno` realms and packages). It parses Gno source files with Go's standard library AST parser and checks for access-control bugs, realm-crossing mistakes, reentrancy patterns, gas-limit DoS vectors, and non-deterministic code.

The tool compiles with zero external dependencies using Go 1.22 or newer.

## Build and install

Build the binary from source:

```bash
go build -o aegis ./cmd/aegis
```

Or install it into your `GOBIN`:

```bash
go install github.com/elangrr/aegis/cmd/aegis@latest
```

## Quick start

Scan a local file or directory:

```bash
aegis scan ./r/demo/vault
```

Change the output format (`text`, `json`, or `sarif`) or fail threshold (`info`, `low`, `medium`, `high`, `critical`, or `none`):

```bash
aegis scan -format json -min-severity medium -fail-on high ./r/demo/vault
aegis scan -format sarif -fail-on none ./r/demo/vault > aegis.sarif
```

Include `*_test.gno` files in a scan:

```bash
aegis scan -include-tests ./r/demo/vault
```

Audit a live realm deployed on Gno.land over read-only RPC:

```bash
aegis scan -realm gno.land/r/demo/boards
aegis scan -realm -rpc https://rpc.gno.land:443 gno.land/r/demo/boards
```

Start the local web playground (default port `47310`), or bind directly to your Tailscale IPv4 address:

```bash
aegis serve
aegis serve -tailscale
aegis serve -addr 127.0.0.1:47310
```

List all built-in rules in text or JSON:

```bash
aegis rules
aegis rules -format json
```

Create a starter `.aegis.toml` in the current directory (fails if the file already exists):

```bash
aegis init
```

Print the installed version:

```bash
aegis version
```

## Built-in rules

| ID | Severity | Category | Description |
| --- | --- | --- | --- |
| `AEG001` | high | access-control | Exported realm function mutates package state or moves coins without checking caller or origin. |
| `AEG002` | high | realm-crossing | Misuse of `cur realm` or `crossing()` (missing parameter, wrong position, duplicate call, or `PreviousRealm()` in a non-crossing helper). |
| `AEG003` | critical | access-control | `OriginCaller()` used for authorization, which allows phishing through an intermediary realm. |
| `AEG004` | medium | access-control | Hardcoded Bech32 `g1...` address in non-test contract logic. |
| `AEG005` | high | value-transfer | `OriginSend()` coins indexed or read without validating length, denom, and amount, or `SendCoins()` called with an unvalidated amount. |
| `AEG006` | critical | reentrancy | Package-level state mutated after an external realm call or `SendCoins()` transfer (Checks-Effects-Interactions violation). |
| `AEG007` | medium | dos | Unbounded `Iterate()`, `ReverseIterate()`, or `IterateByOffset()` whose callback never returns `true`. |
| `AEG008` | medium | reliability | Explicit `panic()` or package-level state mutation inside `Render()`. |
| `AEG009` | medium | error-handling | Error return value from a fallible call discarded with `_`. |
| `AEG010` | high | determinism | `for ... range` over a Go map without collecting and sorting keys. |
| `AEG011` | medium | determinism | `float32` or `float64` types, conversions, or arithmetic in non-test contract code. |
| `AEG012` | medium | reliability | `panic()`, `SendCoins()`, or external realm call inside `init()`. |
| `AEG013` | high | randomness | Block height or block timestamp used as a source of randomness. |
| `AEG014` | high | arithmetic | Narrowing or sign-changing integer conversion on a coin or token amount without a bounds check. |

## Inline ignore comments

Suppress findings on a specific line by placing a comment on the line above or at the end of the line:

```go
//aegis:ignore AEG001
func PublicDeposit() {
    totalDeposits++
}

x := uint64(amount) // aegis:ignore AEG014 -- validated by caller
```

Omit rule IDs to ignore all rules on that line (`//aegis:ignore`).

Suppress rules for an entire file with a file-level directive:

```go
//aegis:ignore-file AEG004
```

Or ignore all rules in a file with `//aegis:ignore-file`.

## Configuration

`aegis` automatically loads `.aegis.toml` from the current working directory if it exists. You can also pass `-config <path>` to `aegis scan` or `aegis serve`.

See [.aegis.example.toml](.aegis.example.toml) for a starter file:

```toml
min_severity = "info"
disabled_rules = []
exclude = [
  "*_filetest.gno",
  "testdata",
]
include_tests = false
rpc_url = "https://rpc.gno.land:443"

[severity_overrides]
# AEG009 = "high"
```

## GitHub Action and SARIF upload

This repository includes a composite GitHub Action in [action.yml](action.yml). It builds `aegis`, scans your contract path, and can write a SARIF 2.1.0 report for GitHub Code Scanning.

```yaml
name: Security scan

on:
  push:
    branches: [main]
  pull_request:

jobs:
  aegis:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - name: Run aegis
        id: aegis
        uses: elangrr/aegis@main
        with:
          path: ./r
          format: text
          fail-on: high
          sarif-file: aegis.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.aegis.outputs.sarif-file }}
```

Available action inputs: `path` (default `.`), `config`, `format` (default `text`), `fail-on` (default `high`), `sarif-file`, and `go-version` (default `1.22`).

## License

MIT. See [LICENSE](LICENSE).
