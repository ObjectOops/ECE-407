"""Command-line interface. Orchestrates the ``prov`` executable via subprocess and
JSON (implementation notes §3.1). The only module that touches files or processes.

Commands so far:
- ``testvectors``: write testvectors/image.png and image.json.
- ``calibrate DIR``: measure pHash distances and watermark reliability on a
  folder of photos, and recommend τ (see calibrate.py).
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

from PIL import Image

from .canon import canonical_pixels, image_hash, to_rgb_array
from .phash import fingerprint
from .synthetic import synthetic_image

REPO = Path(__file__).resolve().parents[2]

IMAGE_VECTOR_SEED = 1
IMAGE_VECTOR_SIZE = (96, 64)


def cmd_testvectors(args) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    w, h = IMAGE_VECTOR_SIZE
    rgb = synthetic_image(IMAGE_VECTOR_SEED, w, h)
    Image.fromarray(rgb).save(out / "image.png", optimize=True)
    rgb_back = to_rgb_array(Image.open(out / "image.png"))
    vector = {
        "description": "h_I and f (spec §3.5) of image.png, a synthetic image (provimg.synthetic)",
        "file": "image.png",
        "synthetic_seed": IMAGE_VECTOR_SEED,
        "width": w,
        "height": h,
        "canonical_pixels_sha256": hashlib.sha256(canonical_pixels(rgb_back)).hexdigest(),
        "h_i": image_hash(rgb_back).hex(),
        "f": fingerprint(rgb_back).hex(),
    }
    (out / "image.json").write_text(json.dumps(vector, indent=2, sort_keys=True) + "\n")
    print(f"wrote {out / 'image.png'} and {out / 'image.json'}")
    return 0


def load_photos(folder: Path, max_side: int) -> dict:
    """Load every JPEG/PNG in a folder as RGB, downscaled so the long side is at most max_side."""
    from .geometry import resize

    photos = {}
    for path in sorted(folder.iterdir()):
        if path.suffix.lower() not in (".jpg", ".jpeg", ".png"):
            continue
        rgb = to_rgb_array(Image.open(path))
        h, w = rgb.shape[:2]
        if max(h, w) > max_side:
            scale = max_side / max(h, w)
            rgb = resize(rgb, round(w * scale), round(h * scale))
        photos[path.name] = rgb
    return photos


def cmd_calibrate(args) -> int:
    from .calibrate import run_calibration

    photos = load_photos(Path(args.photos), args.max_side)
    if len(photos) < 2:
        print(f"need at least two photos in {args.photos} (see scripts/fetch-photos.sh)", file=sys.stderr)
        return 1
    report = run_calibration(photos, log=lambda s: print(s, file=sys.stderr))
    text = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n")
    print(text)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provimg", description="Image side of blind provenance signatures (see SPEC.md)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("testvectors", help="write testvectors/image.png and image.json")
    p.add_argument("--out", default=str(REPO / "testvectors"))
    p.set_defaults(func=cmd_testvectors)

    p = sub.add_parser("calibrate", help="measure pHash and watermark behaviour on a photo folder and recommend tau")
    p.add_argument("photos", help="folder of JPEG/PNG photos")
    p.add_argument("--max-side", type=int, default=800, help="downscale photos so the long side is at most this (default 800)")
    p.add_argument("--out", help="also write the JSON report to this file")
    p.set_defaults(func=cmd_calibrate)

    args = parser.parse_args(argv)
    return args.func(args)
