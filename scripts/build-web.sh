#!/usr/bin/env bash
# Build the static web demo into web/dist/.
#   1. Build prov-web.wasm with the GHC wasm toolchain (cabal.project.wasm).
#   2. Generate the JSFFI glue module with GHC's post-link script.
#   3. Copy the pages, the Python package (also zipped for Pyodide), the vendored
#      circuit, the JS dependencies (browser_wasi_shim, KaTeX), and the test
#      images (web/test_data.zip, if present; served at /test_data.zip).
# Requires ~/.ghc-wasm (see .devcontainer/post-create.sh) and `npm ci` in web/.
# Pyodide and its packages are loaded from the jsDelivr CDN at runtime, not bundled.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="$ROOT/web/dist"

"$HERE/wasm-cabal" build prov-web
WASM="$("$HERE/wasm-cabal" list-bin -v0 prov-web)"

# shellcheck disable=SC1091
source "$HOME/.ghc-wasm/env"
cd "$ROOT"

rm -rf "$OUT"
mkdir -p "$OUT/py" "$OUT/circuits" "$OUT/vendor"
cp "$WASM" "$OUT/prov-web.wasm"
"$(wasm32-wasi-ghc --print-libdir)/post-link.mjs" -i "$OUT/prov-web.wasm" -o "$OUT/ghc_wasm_jsffi.js"

cp web/index.html web/reference.html web/demo.html web/style.css web/katex-init.js \
   web/app.js web/worker.js "$OUT/"
cp -r py/provimg "$OUT/py/"
find "$OUT/py" -name '__pycache__' -prune -exec rm -rf {} +
# The worker unpacks this archive into Pyodide's file system.
(cd "$OUT/py" && python3 -m zipfile -c "$OUT/provimg.zip" provimg)
cp circuits/sha256.txt "$OUT/circuits/"
cp -r web/node_modules/@bjorn3/browser_wasi_shim/dist "$OUT/vendor/browser_wasi_shim"
mkdir -p "$OUT/vendor/katex/contrib"
cp -r web/node_modules/katex/dist/katex.min.css web/node_modules/katex/dist/katex.min.js \
      web/node_modules/katex/dist/fonts "$OUT/vendor/katex/"
cp web/node_modules/katex/dist/contrib/auto-render.min.js "$OUT/vendor/katex/contrib/"

if [[ -f web/test_data.zip ]]; then
  cp web/test_data.zip "$OUT/"
else
  echo "Note: web/test_data.zip not found; the build has no test images." >&2
fi

echo "Built $OUT"
