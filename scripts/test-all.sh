#!/usr/bin/env bash
# Run every test suite: native Haskell, Haskell under wasm, and Python.
# Set SKIP_WASM=1 to skip the wasm run.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$HERE/.."
cd "$ROOT"

printf '\n==> Haskell (native)\n'
cabal test all

if [[ -z "${SKIP_WASM:-}" ]]; then
  printf '\n==> Haskell (wasm)\n'
  "$HERE/test-wasm.sh"
fi

printf '\n==> Building prov (used by the Python end-to-end tests)\n'
cabal build -v0 exe:prov

printf '\n==> Python\n'
if [[ ! -x py/.venv/bin/python ]]; then
  echo "py/.venv not found; run .devcontainer/post-create.sh first." >&2
  exit 1
fi
# pytest exits with 5 when it collects no tests; accept that until tests exist.
(cd py && .venv/bin/python -m pytest -q) || [[ $? -eq 5 ]]
