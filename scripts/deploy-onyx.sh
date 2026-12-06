#!/usr/bin/env bash
set -euo pipefail

# Deploy helper for the on-chain Aegis Registry realm (gno.land/r/g1llc3lq3zmjtjdk29dk52munrzxt5ne746cl7r8/aegis).
# Never hardcodes keys or mnemonics. By default, runs tests, scans the realm
# with aegis, and prints the gnokey command without broadcasting.
#
# Usage:
#   ./scripts/deploy-onyx.sh
#   KEY_NAME=mykey ./scripts/deploy-onyx.sh --broadcast

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PKG_DIR="${PKG_DIR:-./realm/r/fluxen/aegis}"
PKG_PATH="${PKG_PATH:-gno.land/r/g1llc3lq3zmjtjdk29dk52munrzxt5ne746cl7r8/aegis}"
REMOTE="${REMOTE:-https://rpc.onyx.testnets.gno.land:443}"
RPC_URL="${RPC_URL:-${REMOTE}}"
GAS_FEE="${GAS_FEE:-1000000ugnot}"
GAS_WANTED="${GAS_WANTED:-5000000}"
KEY_NAME="${KEY_NAME:-}"
CHAIN_ID="${CHAIN_ID:-onyx-1}"
BROADCAST=false

for arg in "$@"; do
  case "${arg}" in
    --broadcast)
      BROADCAST=true
      ;;
    -h|--help)
      cat <<'EOF'
Usage: ./scripts/deploy-onyx.sh [--broadcast]

Runs gno tests and aegis static analysis against ./realm/r/fluxen/aegis, then
prints the gnokey maketx addpkg command to deploy gno.land/r/g1llc3lq3zmjtjdk29dk52munrzxt5ne746cl7r8/aegis.

Environment variables:
  KEY_NAME    gnokey account name (required with --broadcast)
  CHAIN_ID    target Gno.land chain ID (default: onyx)
  REMOTE      Tendermint2 RPC endpoint (default: https://rpc.onyx.testnets.gno.land:443)
  RPC_URL     Alias overriding REMOTE (default: $REMOTE)
  GAS_FEE     transaction gas fee (default: 1000000ugnot)
  GAS_WANTED  transaction gas limit (default: 5000000)
EOF
      exit 0
      ;;
    *)
      echo "Unknown argument: ${arg}" >&2
      exit 2
      ;;
  esac
done

cd "${ROOT_DIR}"

if [[ ! -d "${PKG_DIR}" ]]; then
  echo "Error: realm directory not found: ${PKG_DIR}" >&2
  exit 1
fi

echo "==> Running gno test ${PKG_DIR}"
gno test "${PKG_DIR}"

echo "==> Running aegis scan -fail-on info ${PKG_DIR}"
if command -v aegis >/dev/null 2>&1; then
  aegis scan -fail-on info "${PKG_DIR}"
else
  go run ./cmd/aegis scan -fail-on info "${PKG_DIR}"
fi

DISPLAY_KEY="${KEY_NAME:-<your-key>}"
DISPLAY_CHAIN="${CHAIN_ID:-onyx}"

echo ""
echo "==> Deploy command for ${PKG_PATH}:"
cat <<EOF
gnokey maketx addpkg \\
  -pkgpath "${PKG_PATH}" \\
  -pkgdir "${PKG_DIR}" \\
  -gas-fee "${GAS_FEE}" \\
  -gas-wanted "${GAS_WANTED}" \\
  -broadcast \\
  -chainid "${DISPLAY_CHAIN}" \\
  -remote "${RPC_URL}" \\
  "${DISPLAY_KEY}"
EOF

if [[ "${BROADCAST}" == "true" ]]; then
  if [[ -z "${KEY_NAME}" || -z "${CHAIN_ID}" ]]; then
    echo "" >&2
    echo "Error: --broadcast requires both KEY_NAME and CHAIN_ID to be set." >&2
    echo "Example: KEY_NAME=mykey CHAIN_ID=onyx ./scripts/deploy-onyx.sh --broadcast" >&2
    exit 2
  fi

  if ! command -v gnokey >/dev/null 2>&1; then
    echo "Error: gnokey not found in PATH." >&2
    exit 1
  fi

  echo ""
  echo "==> Broadcasting addpkg transaction with gnokey account '${KEY_NAME}' on chain '${CHAIN_ID}'..."
  exec gnokey maketx addpkg \
    -pkgpath "${PKG_PATH}" \
    -pkgdir "${PKG_DIR}" \
    -gas-fee "${GAS_FEE}" \
    -gas-wanted "${GAS_WANTED}" \
    -broadcast \
    -chainid "${CHAIN_ID}" \
    -remote "${RPC_URL}" \
    "${KEY_NAME}"
else
  echo ""
  echo "Dry run complete. Re-run with KEY_NAME=<name> ./scripts/deploy-onyx.sh --broadcast to deploy."
fi
