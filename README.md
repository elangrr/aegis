# aegis

`aegis` is a static security analyzer and audit attestation tool for Gno smart contracts (`.gno` realms and packages). It parses Gno source with Go's standard library AST parser, resolves package-wide call graphs across files in a realm, and checks 14 security rules covering access control, realm crossing, reentrancy, gas-limit DoS vectors, value transfers, and determinism.

The binary compiles with Go 1.22 or newer and has no external Go dependencies.

## Build and install

Build from source:

```bash
go build -o aegis ./cmd/aegis
```

Or install into your `GOBIN`:

```bash
go install github.com/elangrr/aegis/cmd/aegis@latest
```

## CLI commands

### Scan local contracts or live realms

Scan a local file or directory:

```bash
aegis scan ./r/demo/vault
```

Print a deterministic security score and letter grade (`A` through `F`) below the summary:

```bash
aegis scan -score ./r/demo/vault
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

### Generate key-free attestations

`aegis attest` analyzes a local realm or a live realm over RPC, computes the SHA-256 hash of its `.gno` sources and its deterministic security score, and outputs a signing payload for the on-chain Aegis Registry. It never reads or handles private keys.

```bash
# Local path (infers realm path from gno.mod or directory layout, or pass -realm-path)
aegis attest -realm-path gno.land/r/demo/vault -key mykey ./r/demo/vault

# Live realm over RPC
aegis attest -realm -key mykey gno.land/r/demo/boards

# Machine-readable JSON with attestation, gnokey command, and Adena payload
aegis attest -format json -realm gno.land/r/demo/boards

# Adena wallet DoContract() payload only
aegis attest -format adena -realm gno.land/r/demo/boards
```

Flags for `aegis attest`:

- `-realm`: fetch the live realm over RPC instead of scanning a local path.
- `-realm-path <path>`: realm path to record in the attestation (automatic with `-realm`; required for local paths when not inferable from `gno.mod` or path segments).
- `-registry <path>`: target Aegis Registry realm path (default `gno.land/r/fluxen/aegis`).
- `-key <name>`: `gnokey` account name placeholder in the printed command (default `<your-key>`).
- `-rpc <url>`: RPC endpoint (defaults to `rpc_url` in `.aegis.toml`).
- `-format text|json|adena`: output format (default `text`).

### Onyx Testnet Security Explorer web UI

Start the local web server on `127.0.0.1:47310`:

```bash
aegis serve
```

Point the explorer at a specific RPC endpoint or bind directly to your Tailscale IPv4 address:

```bash
aegis serve -rpc https://rpc.gno.land:443
aegis serve -tailscale
aegis serve -addr 127.0.0.1:47310
```

The web UI includes:

- Live Onyx realm scoreboard with cached security scores and grades.
- Inline annotated source viewer that highlights findings on the exact lines of each `.gno` file.
- Adena wallet one-click attestation, which builds a `/vm.m_call` transaction to the on-chain registry and hands it to `window.adena.DoContract()` for signing in the browser.
- Interactive playground for pasting and scanning `.gno` source directly.

### Other commands

List all built-in rules in text or JSON:

```bash
aegis rules
aegis rules -format json
```

Create a starter `.aegis.toml` in the current directory (exits non-zero if the file already exists):

```bash
aegis init
```

Print the version:

```bash
aegis version
```

## On-chain Aegis Registry realm

The repository includes the on-chain Aegis Registry realm at `realm/r/fluxen/aegis` (deployed at `gno.land/r/fluxen/aegis`). It stores deterministic audit attestations keyed by realm path, including the SHA-256 source hash, security score, letter grade, severity counts, auditor address, block height, and `aegis` version.

Use [scripts/deploy-onyx.sh](scripts/deploy-onyx.sh) to test, self-scan, and deploy the registry realm without hardcoding keys or mnemonics:

```bash
# Dry run: runs gno test, aegis scan -fail-on info, and prints the gnokey command
./scripts/deploy-onyx.sh

# Broadcast using your local gnokey account
KEY_NAME=mykey CHAIN_ID=onyx ./scripts/deploy-onyx.sh --broadcast
```

## Built-in rules

`aegis` builds a package-wide call graph across all `.gno` files in a target so rules like `AEG001`, `AEG002`, and `AEG006` track helper calls across files.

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

`aegis` automatically loads `.aegis.toml` from the current working directory if it exists. You can also pass `-config <path>` to `aegis scan`, `aegis attest`, or `aegis serve`.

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
