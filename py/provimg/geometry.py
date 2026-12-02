"""Candidate-geometry search for watermark extraction (spec §9, §12.3).

The watermark can only be read at the geometry it was embedded at, and the
verifier doesn't know what happened to the image since. So it guesses: each
candidate is a correction (a resize or a small rotation) to apply before
extraction. A wrong guess yields random bits, which never pass the RSA
signature check, so guessing has no false positives, only a cost (one
extraction per candidate).

Order of candidates:
1. identity (the image as given);
2. resizes to common original sizes with the image's aspect ratio, nearest
   to the current size first (undoes downscaling by a platform), between
   ``MIN_SCALE`` and ``MAX_SCALE`` times the current size (a phone's 4032 px
   shrunk to 1080 px is a factor 3.7);
3. small rotations back by ±1…±5° about the centre, keeping the size;
4. the seven other orientations: rotations by 90°, 180°, and 270°, and the
   four flips (undoes a rotated or mirrored copy; these corrections are exact,
   since they only move pixels).

Corrections are not combined: a copy that was both turned by 90° and
downscaled is not recovered.

Downscaled-then-upscaled images have lost detail; the calibration
(calibrate.py) measures how often extraction still succeeds.
"""

from dataclasses import dataclass
from typing import Callable, Iterator

import cv2
import numpy as np

# Long-side sizes, in pixels, that cameras, phones and platforms commonly produce.
COMMON_LONG_SIDES = (
    320, 480, 512, 600, 640, 720, 768, 800, 960, 1024, 1080, 1200, 1280, 1366, 1440,
    1600, 1920, 2048, 2560, 3000, 3264, 3840, 4000, 4032, 4096,
)

MAX_ROTATION_DEGREES = 5

# Resize guesses range from half to four times the current long side.
MIN_SCALE = 0.5
MAX_SCALE = 4.0


@dataclass(frozen=True)
class Candidate:
    name: str
    apply: Callable[[np.ndarray], np.ndarray]


def resize(rgb: np.ndarray, width: int, height: int) -> np.ndarray:
    interp = cv2.INTER_AREA if width * height < rgb.shape[0] * rgb.shape[1] else cv2.INTER_CUBIC
    return np.ascontiguousarray(cv2.resize(rgb, (width, height), interpolation=interp))


def rotate(rgb: np.ndarray, degrees: float) -> np.ndarray:
    """Rotate about the centre, keeping the size (corners are filled by reflection)."""
    h, w = rgb.shape[:2]
    m = cv2.getRotationMatrix2D((w / 2, h / 2), degrees, 1.0)
    return np.ascontiguousarray(cv2.warpAffine(rgb, m, (w, h), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REFLECT))


# The seven non-identity orientations (the dihedral group of the rectangle).
# Angles are counterclockwise, as for ``rotate``; each correction is its own
# undo except the two quarter turns, which undo each other.
ORIENTATIONS = (
    ("rotate by +90°", lambda img: np.rot90(img, 1)),
    ("rotate by 180°", lambda img: np.rot90(img, 2)),
    ("rotate by -90°", lambda img: np.rot90(img, -1)),
    ("flip left-right", lambda img: img[:, ::-1]),
    ("flip top-bottom", lambda img: img[::-1]),
    ("flip about the main diagonal", lambda img: img.transpose(1, 0, 2)),
    ("flip about the other diagonal", lambda img: np.rot90(img, 2).transpose(1, 0, 2)),
)


def candidates(shape: tuple, long_sides=COMMON_LONG_SIDES, max_rotation: int = MAX_ROTATION_DEGREES) -> Iterator[Candidate]:
    h, w = shape[0], shape[1]
    yield Candidate("identity", lambda img: img)

    long_side = max(h, w)
    sizes = []
    for target in sorted(long_sides, key=lambda s: abs(s - long_side)):
        if target == long_side or not (MIN_SCALE <= target / long_side <= MAX_SCALE):
            continue
        scale = target / long_side
        size = (max(1, round(w * scale)), max(1, round(h * scale)))
        if size not in sizes:
            sizes.append(size)
    for tw, th in sizes:
        yield Candidate(f"resize to {tw}×{th}", lambda img, tw=tw, th=th: resize(img, tw, th))

    for deg in range(1, max_rotation + 1):
        for sign in (1, -1):
            angle = sign * deg
            yield Candidate(f"rotate by {angle:+d}°", lambda img, a=angle: rotate(img, a))

    for name, turn in ORIENTATIONS:
        yield Candidate(name, lambda img, turn=turn: np.ascontiguousarray(turn(img)))
