#!/usr/bin/env bash
# Runs once after the devcontainer is created (postCreateCommand).
# Safe to re-run: each step skips work that is already done.
#
# Optional environment variables:
#   SKIP_WASM=1           skip the GHC wasm toolchain (~1 GB download)
#   SKIP_HASKELL_DEPS=1   skip pre-building native Haskell dependencies
#   INSTALL_PLAYWRIGHT=1  install headless Chromium for browser smoke tests
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# ghc-wasm-meta revision and flavour. 9.10 matches the native GHC 9.10.3.
# This revision installs the wasm32-wasi-ghc 9.10 bindist 20260731T193144,
# the one the web demo was tested with (2026-11-29).
GHC_WASM_META_REV=8079eb96bbc63823d99ad8acaff0765532625474
GHC_WASM_FLAVOUR=9.10

step() { printf '\n==> %s\n' "$*"; }

step "System packages"
# zstd: needed by ghc-wasm-meta's setup.sh.
# libgl1, libglib2.0-0t64: shared libraries that opencv-python loads on import.
sudo apt-get update -qq
sudo apt-get install -y -qq --no-install-recommends zstd libgl1 libglib2.0-0t64

if [[ -z "${SKIP_WASM:-}" ]]; then
  step "GHC wasm toolchain (ghc-wasm-meta ${GHC_WASM_META_REV:0:8}, flavour ${GHC_WASM_FLAVOUR})"
  if [[ -x "$HOME/.ghc-wasm/wasm32-wasi-ghc/bin/wasm32-wasi-ghc" ]]; then
    echo "Already installed in ~/.ghc-wasm"
  else
    tmp="$(mktemp -d)"
    curl -fsSL --retry 5 \
      "https://gitlab.haskell.org/haskell-wasm/ghc-wasm-meta/-/archive/${GHC_WASM_META_REV}/ghc-wasm-meta-${GHC_WASM_META_REV}.tar.gz" \
      | tar xz --strip-components=1 -C "$tmp"
    FLAVOUR="$GHC_WASM_FLAVOUR" "$tmp/setup.sh"
    rm -rf "$tmp"
  fi
fi

step "Trim unused toolchain files"
# The Haskell feature installs HLS builds for six GHC versions (~2.4 GB); only
# the one matching our GHC is used. HTML docs for both GHCs (~1.5 GB) are unused.
ghc_ver="$(ghc --numeric-version)"
for hls in "$HOME"/.local/share/ghcup/hls/*; do
  [[ -d "$hls" ]] || continue
  for d in "$hls"/lib/haskell-language-server-*/lib/*; do
    [[ "$(basename "$d")" == "$ghc_ver" ]] || rm -rf "$d"
  done
  for f in "$hls"/bin/haskell-language-server-[0-9]*; do
    [[ "$(basename "$f")" == "haskell-language-server-$ghc_ver" ]] || rm -f "$f"
  done
done
find "$HOME/.local/bin" -maxdepth 1 -xtype l -name 'haskell-language-server-*' -delete
rm -rf "$HOME/.local/share/ghcup/ghc/$ghc_ver/share/doc" \
       "$HOME/.ghc-wasm/wasm32-wasi-ghc/doc" \
       "$HOME/.cache/ghcup"

step "Native Haskell"
cabal update
if [[ -z "${SKIP_HASKELL_DEPS:-}" ]]; then
  cabal build all --only-dependencies
fi

step "Python virtual environment (py/.venv)"
# /workspaces survives container rebuilds, so recreate the venv if it was made
# by a different Python (or is broken).
want="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
have="$(py/.venv/bin/python -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || true)"
if [[ "$have" != "$want" ]]; then
  rm -rf py/.venv
  python3 -m venv py/.venv
fi
py/.venv/bin/python -m pip install -q --no-cache-dir --upgrade pip
py/.venv/bin/python -m pip install -q --no-cache-dir -r py/requirements-dev.txt

step "Web dependencies"
if command -v npm >/dev/null 2>&1; then
  (cd web && npm ci --no-audit --no-fund)
  if [[ -n "${INSTALL_PLAYWRIGHT:-}" ]]; then
    (cd web && npx playwright install --with-deps chromium)
  fi
else
  echo "npm not found; skipping. Add the Node devcontainer feature, then run: (cd web && npm ci)"
fi

step "Done"
echo "See README.md, \"Building and running\". Quick start:"
echo "  scripts/test-all.sh     every test suite (native, wasm, Python)"
echo "  scripts/serve-web.sh    build the web demo and serve it on :8000"
