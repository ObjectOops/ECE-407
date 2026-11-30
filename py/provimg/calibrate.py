"""Calibrate the pHash threshold τ and measure watermark reliability (spec §3.5, §12.3, §15).

Input: a set of photos (RGB arrays; the CLI loads them). For each photo:

1. Embed a random payload of the ``dev`` (456 bits) and ``poc`` (840 bits)
   sizes.
2. Apply common transformations to the watermarked copy (``TRANSFORMS``):
   lossy re-encoding, a platform-style downscale, a "screenshot" (downscale
   plus JPEG), a brightness change, noise, a small rotation, a small crop.
3. Record the pHash distance between the original's f and the transformed
   copy's, and whether the geometry search (geometry.py) recovers the exact
   payload. The signature check is simulated by comparing with the embedded
   payload, which is exactly what a valid σ would certify.

Separately, the pHash distances between all pairs of *different* photos
give the false-match side. The recommended τ is the largest value that no
pair of different photos reaches (no false matches on this set), and the
report shows what fraction of transformed copies it accepts.

The photo set is small (tens of images), so the numbers are indicative,
not a guarantee: pHash is not collision-resistant anyway (spec §11.1).
"""

import itertools
import time
from typing import Callable, Dict

import cv2
import numpy as np

from .geometry import resize, rotate
from .payload import payload_bits
from .phash import fingerprint, hamming
from .verify import Outcome, verify
from .watermark import Watermarker, default_watermarker

PAYLOAD_SIZES = {"dev": 128, "poc": 512}  # profile -> k


def _jpeg(rgb: np.ndarray, quality: int) -> np.ndarray:
    ok, enc = cv2.imencode(".jpg", np.ascontiguousarray(rgb[:, :, ::-1]), [cv2.IMWRITE_JPEG_QUALITY, quality])
    return np.ascontiguousarray(cv2.imdecode(enc, cv2.IMREAD_COLOR)[:, :, ::-1])


def _scale(rgb: np.ndarray, factor: float) -> np.ndarray:
    h, w = rgb.shape[:2]
    return resize(rgb, max(1, round(w * factor)), max(1, round(h * factor)))


def _platform_size(rgb: np.ndarray, long_side: int = 640) -> np.ndarray:
    """Downscale so the long side is a listed common size (as a platform would)."""
    h, w = rgb.shape[:2]
    return _scale(rgb, long_side / max(h, w))


def _crop(rgb: np.ndarray, frac: float) -> np.ndarray:
    h, w = rgb.shape[:2]
    dy, dx = int(h * frac), int(w * frac)
    return np.ascontiguousarray(rgb[dy : h - dy, dx : w - dx])


def _noise(rgb: np.ndarray) -> np.ndarray:
    rng = np.random.default_rng(0)
    return np.clip(rgb.astype(np.int16) + rng.integers(-8, 9, rgb.shape), 0, 255).astype(np.uint8)


TRANSFORMS: Dict[str, Callable[[np.ndarray], np.ndarray]] = {
    "none": lambda img: img,
    "jpeg 90": lambda img: _jpeg(img, 90),
    "jpeg 75": lambda img: _jpeg(img, 75),
    "jpeg 50": lambda img: _jpeg(img, 50),
    "downscale to 640 px": _platform_size,
    "screenshot (to 640 px + jpeg 85)": lambda img: _jpeg(_platform_size(img), 85),
    "brightness +15": lambda img: np.clip(img.astype(np.int16) + 15, 0, 255).astype(np.uint8),
    "noise ±8": _noise,
    "rotate 2°": lambda img: rotate(img, 2),
    "crop 5% per side": lambda img: _crop(img, 0.05),
}


def _summary(values) -> dict:
    a = np.asarray(values)
    if a.size == 0:
        return {}
    return {
        "min": int(a.min()),
        "p1": float(np.percentile(a, 1)),
        "p5": float(np.percentile(a, 5)),
        "median": float(np.median(a)),
        "p95": float(np.percentile(a, 95)),
        "max": int(a.max()),
    }


def run_calibration(
    photos: Dict[str, np.ndarray],
    watermarker: Watermarker = None,
    log: Callable[[str], None] = lambda s: None,
) -> dict:
    wm = watermarker or default_watermarker()
    rng = np.random.default_rng(2026)
    names = sorted(photos)
    f0 = {n: fingerprint(photos[n]) for n in names}

    same = {t: [] for t in TRANSFORMS}
    recovered = {p: {t: 0 for t in TRANSFORMS} for p in PAYLOAD_SIZES}
    candidates_used = {p: {t: [] for t in TRANSFORMS} for p in PAYLOAD_SIZES}
    embed_shift = []
    tried = {p: 0 for p in PAYLOAD_SIZES}
    start = time.time()

    for i, name in enumerate(names, 1):
        img = photos[name]
        for profile, k in PAYLOAD_SIZES.items():
            nbits = payload_bits(k)
            if nbits > wm.capacity(img.shape):
                log(f"{name}: too small for the {profile} payload, skipped")
                continue
            tried[profile] += 1
            bits = rng.integers(0, 2, nbits).astype(bool)
            marked = wm.embed(img, bits)
            packed = np.packbits(bits).tobytes()
            expected = (packed[1:33], packed[33:41], packed[41:])

            def check(h_i, f, sigma, expected=expected):
                return (h_i, f, sigma) == expected

            if profile == "poc":
                embed_shift.append(hamming(f0[name], fingerprint(marked)))
            for tname, transform in TRANSFORMS.items():
                attacked = transform(marked)
                if profile == "poc":
                    same[tname].append(hamming(f0[name], fingerprint(attacked)))
                # tau is irrelevant here: only whether the payload is found.
                report = verify(attacked, check, k, tau=64, watermarker=wm)
                if report.outcome == Outcome.PERCEPTUAL:
                    recovered[profile][tname] += 1
                    candidates_used[profile][tname].append(report.candidates_tried)
        log(f"[{i}/{len(names)}] {name} {img.shape[1]}×{img.shape[0]} ({time.time() - start:.0f} s)")

    different = [hamming(f0[a], f0[b]) for a, b in itertools.combinations(names, 2)]
    tau = max(0, min(different) - 1) if different else None
    accepted = {
        t: (sum(d <= tau for d in ds) / len(ds) if ds and tau is not None else None) for t, ds in same.items()
    }

    return {
        "photos": len(names),
        "pairs_of_different_photos": len(different),
        "phash_distance_between_different_photos": _summary(different),
        "phash_shift_from_embedding_poc_payload": _summary(embed_shift),
        "phash_distance_original_vs_transformed_watermarked_copy": {t: _summary(ds) for t, ds in same.items()},
        "recommended_tau": tau,
        "fraction_of_transformed_copies_within_recommended_tau": accepted,
        "watermark_payload_recovered": {
            p: {t: f"{recovered[p][t]}/{tried[p]}" for t in TRANSFORMS} for p in PAYLOAD_SIZES
        },
        "median_candidates_tried_when_recovered": {
            p: {t: (float(np.median(c)) if c else None) for t, c in candidates_used[p].items()} for p in PAYLOAD_SIZES
        },
    }
