"""Watermark embed/extract interface, with interchangeable backends (spec §12.2).

A backend embeds a bit string into an RGB image and extracts a bit string of
known length back out. Extraction is blind (it needs only the image and the
length) and assumes the original geometry, which is why verification runs a
geometry search first (spec §9, geometry.py).

Backends:
- ``BlindWatermark`` (blind.py, the default): ``blind_watermark``.
- ``InvisibleWatermark`` (invisible.py, optional, native only): the
  ``dwtDctSvd`` method of ``invisible-watermark``.
"""

from typing import Protocol

import numpy as np


class Watermarker(Protocol):
    name: str

    def capacity(self, shape: tuple) -> int:
        """Bits that fit into an image of this shape."""
        ...

    def embed(self, rgb: np.ndarray, bits: np.ndarray) -> np.ndarray:
        """Return a watermarked copy (uint8 RGB, same shape)."""
        ...

    def extract(self, rgb: np.ndarray, nbits: int) -> np.ndarray:
        """Return nbits extracted bits (bool array)."""
        ...


def default_watermarker() -> Watermarker:
    from .blind import BlindWatermark

    return BlindWatermark()


def get_watermarker(name: str) -> Watermarker:
    if name == "blind":
        from .blind import BlindWatermark

        return BlindWatermark()
    if name == "invisible":
        from .invisible import InvisibleWatermark

        return InvisibleWatermark()
    raise ValueError(f"unknown watermark backend {name!r} (expected 'blind' or 'invisible')")
