"""Perceptual fingerprint f: 64-bit pHash and Hamming-distance matching (spec §3.5, §12.1).

f is ``imagehash.phash`` with its default parameters: the image is converted
to greyscale, resized to 32×32 (Lanczos), transformed with a 2-D DCT, and the
8×8 lowest frequencies are compared with their median. The 64 resulting bits,
row by row, form f; as bytes, the first bit is the most significant bit of
the first byte (the same as ``str(imagehash.phash(...))`` read as hex).

Two images "look alike" when the Hamming distance of their fingerprints is at
most τ. τ is calibrated by ``python -m provimg calibrate`` (see calibrate.py).
On the POC photo set (28 public-domain photos, 378 pairs, M6), different
photos were never closer than 14, while watermarked copies after JPEG,
downscaling, screenshots, brightness and noise stayed within 4, and after a
2° rotation within 12. ``DEFAULT_TAU = 12`` accepts all of those and keeps a
one-bit margin below the closest pair of different photos. A 5% crop moves
pHash by 4–16, so cropped copies are accepted only about two times in three.
pHash is **not** collision-resistant (spec §11.1): PERCEPTUAL is a weak claim.
"""

import imagehash
import numpy as np

from .canon import to_pil

FINGERPRINT_BYTES = 8

# Calibrated on the POC photo set; see the module docstring and README.
DEFAULT_TAU = 12


def fingerprint(rgb: np.ndarray) -> bytes:
    """f = pHash of the image, 8 bytes."""
    return bytes.fromhex(str(imagehash.phash(to_pil(rgb))))


def hamming(f1: bytes, f2: bytes) -> int:
    if len(f1) != FINGERPRINT_BYTES or len(f2) != FINGERPRINT_BYTES:
        raise ValueError("fingerprints must be 8 bytes")
    return (int.from_bytes(f1, "big") ^ int.from_bytes(f2, "big")).bit_count()


def looks_alike(f1: bytes, f2: bytes, tau: int = DEFAULT_TAU) -> bool:
    return hamming(f1, f2) <= tau
