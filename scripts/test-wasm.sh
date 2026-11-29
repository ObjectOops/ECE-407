#!/usr/bin/env bash
# Build the Haskell test suites for wasm and run each one under wasmtime.
# Extra arguments are passed to every test binary (e.g. `-p pattern` for tasty).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUITES=(prov-core-test prov-adversary-test)

"$HERE/wasm-cabal" build "${SUITES[@]}"

# shellcheck disable=SC1091
source "$HOME/.ghc-wasm/env"
status=0
for suite in "${SUITES[@]}"; do
  printf '\n==> %s (wasm)\n' "$suite"
  bin="$("$HERE/wasm-cabal" list-bin -v0 "$suite")"
  # --dir: let tests read test vectors and circuits from the repository.
  wasmtime run --dir "$HERE/..::/" "$bin" "$@" || status=1
done
exit "$status"
