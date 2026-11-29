#!/usr/bin/env bash
# Build the web demo and serve web/dist/ at http://localhost:${PORT:-8000}/.
# Set SKIP_BUILD=1 to serve the existing build.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${SKIP_BUILD:-}" ]] || "$HERE/build-web.sh"
exec python3 -m http.server "${PORT:-8000}" --directory "$HERE/../web/dist"
