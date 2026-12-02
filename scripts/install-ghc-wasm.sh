#!/usr/bin/env bash
# Install the GHC wasm toolchain into ~/.ghc-wasm (skipped if already there).
# Used by .devcontainer/post-create.sh and the GitHub Pages workflow, so both
# build with the same toolchain. Needs curl, jq, unzip, and zstd.
set -euo pipefail

# ghc-wasm-meta revision and flavour. 9.10 matches the native GHC 9.10.3.
# This revision installs the wasm32-wasi-ghc 9.10 bindist 20260731T193144,
# the one the web demo was tested with (2026-11-29).
GHC_WASM_META_REV=8079eb96bbc63823d99ad8acaff0765532625474
GHC_WASM_FLAVOUR=9.10

if [[ -x "$HOME/.ghc-wasm/wasm32-wasi-ghc/bin/wasm32-wasi-ghc" ]]; then
  echo "GHC wasm toolchain already installed in ~/.ghc-wasm"
  exit 0
fi

echo "Installing the GHC wasm toolchain (ghc-wasm-meta ${GHC_WASM_META_REV:0:8}, flavour ${GHC_WASM_FLAVOUR})"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 5 \
  "https://gitlab.haskell.org/haskell-wasm/ghc-wasm-meta/-/archive/${GHC_WASM_META_REV}/ghc-wasm-meta-${GHC_WASM_META_REV}.tar.gz" \
  | tar xz --strip-components=1 -C "$tmp"
FLAVOUR="$GHC_WASM_FLAVOUR" "$tmp/setup.sh"
