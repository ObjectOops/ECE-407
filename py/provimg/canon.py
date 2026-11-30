"""Canonical pixel representation and the exact image hash h_I (spec §3.5).

Images are handled as NumPy arrays of shape (height, width, 3) and dtype
uint8, in RGB order: the in-memory representation used throughout provimg.

    canonical pixels = "PXL1" ‖ u32be(width) ‖ u32be(height) ‖ u8(3) ‖ RGB bytes, row-major
    h_I              = SHA-256(07 ‖ canonical pixels)

Hashing decoded pixels rather than file bytes means stripping metadata or
re-encoding losslessly (PNG to PNG, or BMP) does not change h_I. Lossy
re-encoding (JPEG) does.

Decisions recorded here:
- Any input mode is converted with Pillow's ``convert("RGB")``: an alpha
  channel is dropped (not composited), palette and greyscale images are
  expanded to RGB, and 16-bit images are reduced to 8 bits.
- EXIF orientation is **not** applied: the pixels are hashed as stored. An
  image that a viewer shows rotated still has the hash of its stored pixels.
"""

import hashlib

import numpy as np
from PIL import Image

TAG_IMAGE = 0x07
MAGIC = b"PXL1"


def to_rgb_array(img: Image.Image) -> np.ndarray:
    """Decode a Pillow image to the canonical (H, W, 3) uint8 RGB array."""
    return np.ascontiguousarray(np.asarray(img.convert("RGB"), dtype=np.uint8))


def to_pil(rgb: np.ndarray) -> Image.Image:
    return Image.fromarray(check_rgb(rgb), mode="RGB")


def check_rgb(rgb: np.ndarray) -> np.ndarray:
    if rgb.dtype != np.uint8 or rgb.ndim != 3 or rgb.shape[2] != 3:
        raise ValueError(f"expected an (H, W, 3) uint8 RGB array, got {rgb.dtype} {rgb.shape}")
    return rgb


def canonical_pixels(rgb: np.ndarray) -> bytes:
    """The canonical pixel encoding of spec §3.5."""
    rgb = check_rgb(rgb)
    height, width, _ = rgb.shape
    header = MAGIC + width.to_bytes(4, "big") + height.to_bytes(4, "big") + bytes([3])
    return header + np.ascontiguousarray(rgb).tobytes()


def image_hash(rgb: np.ndarray) -> bytes:
    """h_I = SHA-256(07 ‖ canonical pixels), 32 bytes."""
    return hashlib.sha256(bytes([TAG_IMAGE]) + canonical_pixels(rgb)).digest()
