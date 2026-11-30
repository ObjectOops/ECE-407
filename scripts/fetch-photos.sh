#!/usr/bin/env bash
# Download a small set of public-domain photos for calibrating the pHash
# threshold τ and measuring watermark reliability (python -m provimg calibrate).
#
# Source: the NASA Image and Video Library (images-api.nasa.gov). NASA's
# images are generally not subject to copyright in the US. One "medium"
# JPEG per search term, over deliberately varied subjects.
#
# Output: py/tests/data/photos/ (git-ignored; the photos are not committed).
# Usage: scripts/fetch-photos.sh [OUT_DIR]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/py/tests/data/photos}"
mkdir -p "$OUT"

TERMS=(
  "astronaut portrait" "rocket launch" "aircraft flight" "hurricane" "glacier"
  "volcano" "desert" "forest" "coral reef" "city lights night" "laboratory"
  "wildlife" "sunset" "moon surface" "mars rover" "galaxy" "nebula" "aurora"
  "space shuttle" "wind tunnel" "telescope" "crowd" "river delta" "snow mountains"
  "flowers" "engineers" "balloon" "ocean waves"
)

for term in "${TERMS[@]}"; do
  name="$(echo "$term" | tr ' ' '-')"
  [[ -s "$OUT/$name.jpg" ]] && continue
  query="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$term")"
  url="$(curl -fsS --max-time 30 "https://images-api.nasa.gov/search?q=$query&media_type=image&page_size=10" |
    python3 -c '
import json, sys
items = json.load(sys.stdin)["collection"]["items"]
for item in items:
    for link in item.get("links", []):
        href = link.get("href", "")
        if href.endswith(("~medium.jpg", "~small.jpg")) and href.startswith("https://images-assets.nasa.gov/"):
            # Prefer the medium size; fall back to the link as listed.
            print(href.replace("~small.jpg", "~medium.jpg"), href)
            raise SystemExit
' || true)"
  if [[ -z "$url" ]]; then
    echo "no image for '$term'" >&2
    continue
  fi
  ok=""
  for u in $url; do
    if curl -fsS --max-time 60 -o "$OUT/$name.jpg" "$u" 2>/dev/null; then
      echo "$name.jpg  <-  $u"
      ok=1
      break
    fi
  done
  if [[ -z "$ok" ]]; then
    rm -f "$OUT/$name.jpg"
    echo "download failed for '$term'" >&2
  fi
done
echo "photos in $OUT: $(ls "$OUT" | wc -l)"
