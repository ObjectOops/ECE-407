"""``blind_watermark`` backend (the default).

How the library works (from its source, version 0.4.4): convert to YUV,
take a one-level Haar DWT of each channel, cut the low-frequency band into
4×4 blocks, and in each block DCT → SVD → quantise the top two singular
values to encode one bit. The payload repeats cyclically over all blocks
and all three channels; extraction averages the repeats and clusters the
averages into 0s and 1s. A "password" seeds NumPy's ``RandomState`` to
shuffle the payload bits and the block coefficients. It is a fixed public
constant here: the payload is public by design and its integrity comes from
σ, not from secrecy (spec §12.2).

Adapter details:
- The library expects OpenCV's BGR order, so channels are swapped on the way
  in and out.
- ``embed`` returns floats; they are rounded and clipped to uint8 here, which
  is what any saved file would contain.
- Capacity is one bit per 4×4 block of the half-resolution band, i.e.
  ⌊⌈H/2⌉/4⌋ · ⌊⌈W/2⌉/4⌋ bits; the library requires strictly fewer payload bits.
- The library's welcome banner is switched off.

Extraction is reimplemented here with NumPy (``extract``): the library loops
over the 4×4 blocks in Python, one SVD at a time (about 1.8 µs per pixel),
and the geometry search extracts many times. The vectorised version does
the same steps on all blocks at once (batched DCT as two 4×4 matrix
products, batched SVD) and agrees with the library's extraction
(``extract_reference``, checked by the tests). Embedding uses the library.
"""

import cv2
import numpy as np
import pywt
from blind_watermark import WaterMark, bw_notes
from blind_watermark.bwm_core import one_dim_kmeans, random_strategy1

from ..canon import check_rgb

bw_notes.close()

# Public, fixed "passwords" (seeds for the library's shuffles).
PASSWORD_WM = 407
PASSWORD_IMG = 2026

# The library's quantisation steps for the top two singular values.
D1, D2 = 36, 20


def _dct_matrix(n: int = 4) -> np.ndarray:
    """Orthonormal DCT-II matrix C, so that dct2(X) = C X Cᵀ (as cv2.dct)."""
    c = np.zeros((n, n))
    for k in range(n):
        for i in range(n):
            c[k, i] = np.cos(np.pi * (2 * i + 1) * k / (2 * n)) * np.sqrt((1 if k == 0 else 2) / n)
    return c


_C = _dct_matrix()


class BlindWatermark:
    name = "blind"

    def capacity(self, shape: tuple) -> int:
        h, w = shape[0], shape[1]
        return (((h + 1) // 2) // 4) * (((w + 1) // 2) // 4) - 1

    def embed(self, rgb: np.ndarray, bits: np.ndarray) -> np.ndarray:
        rgb = check_rgb(rgb)
        bits = np.asarray(bits, dtype=bool)
        if bits.size > self.capacity(rgb.shape):
            raise ValueError(
                f"payload of {bits.size} bits does not fit: a {rgb.shape[1]}×{rgb.shape[0]} image holds "
                f"{self.capacity(rgb.shape)} bits"
            )
        wm = WaterMark(password_wm=PASSWORD_WM, password_img=PASSWORD_IMG)
        wm.read_img(img=np.ascontiguousarray(rgb[:, :, ::-1]))
        wm.read_wm(bits, mode="bit")
        out = wm.embed()
        return np.ascontiguousarray(np.clip(np.rint(out), 0, 255).astype(np.uint8)[:, :, ::-1])

    def extract(self, rgb: np.ndarray, nbits: int) -> np.ndarray:
        """Vectorised extraction (same steps as the library's ``extract`` in 'bit' mode)."""
        rgb = check_rgb(rgb)
        if nbits > self.capacity(rgb.shape):
            # Too small to hold the payload (for example a wrong geometry guess):
            # return garbage, which the signature check rejects.
            return np.zeros(nbits, dtype=bool)
        bgr = np.ascontiguousarray(rgb[:, :, ::-1]).astype(np.float32)
        h, w = bgr.shape[:2]
        yuv = cv2.copyMakeBorder(cv2.cvtColor(bgr, cv2.COLOR_BGR2YUV), 0, h % 2, 0, w % 2, cv2.BORDER_CONSTANT, value=(0, 0, 0))
        ca_h, ca_w = (h + 1) // 2, (w + 1) // 2
        bh, bw = ca_h // 4, ca_w // 4
        nblocks = bh * bw
        shuffle = random_strategy1(PASSWORD_IMG, nblocks, 16)
        per_channel = []
        for channel in range(3):
            ca, _ = pywt.dwt2(yuv[:, :, channel], "haar")
            ca = ca.astype(np.float32)[: 4 * bh, : 4 * bw].astype(np.float64)
            blocks = ca.reshape(bh, 4, bw, 4).transpose(0, 2, 1, 3).reshape(nblocks, 4, 4)
            dct = _C @ blocks @ _C.T
            shuffled = np.take_along_axis(dct.reshape(nblocks, 16), shuffle, axis=1).reshape(nblocks, 4, 4)
            s = np.linalg.svd(shuffled, compute_uv=False)
            bit0 = (s[:, 0] % D1 > D1 / 2).astype(np.float64)
            bit1 = (s[:, 1] % D2 > D2 / 2).astype(np.float64)
            per_channel.append((bit0 * 3 + bit1) / 4)
        values = np.concatenate(per_channel)
        positions = np.tile(np.arange(nblocks) % nbits, 3)
        avg = np.bincount(positions, weights=values, minlength=nbits) / np.bincount(positions, minlength=nbits)
        bits = one_dim_kmeans(avg)
        order = np.arange(nbits)
        np.random.RandomState(PASSWORD_WM).shuffle(order)
        out = np.empty(nbits, dtype=bool)
        out[order] = bits
        return out

    def extract_reference(self, rgb: np.ndarray, nbits: int) -> np.ndarray:
        """The library's own (slow) extraction, kept as the reference for tests."""
        rgb = check_rgb(rgb)
        if nbits > self.capacity(rgb.shape):
            return np.zeros(nbits, dtype=bool)
        wm = WaterMark(password_wm=PASSWORD_WM, password_img=PASSWORD_IMG)
        out = wm.extract(embed_img=np.ascontiguousarray(rgb[:, :, ::-1]).astype(np.float32), wm_shape=nbits, mode="bit")
        return np.asarray(out) > 0.5
