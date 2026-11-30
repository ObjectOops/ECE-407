"""``invisible-watermark`` (``dwtDctSvd``) backend. Optional; see requirements-optional.txt.

Native only: the package depends on PyTorch, which Pyodide does not provide.
``dwtDctSvd`` quantises the top singular value of 4×4 DCT blocks of the
DWT band, like ``blind_watermark`` but in one channel (U) and without
shuffling, so it has less redundancy (spec §12.2). The library works in BGR
and needs images of at least 256×256.

Not exercised by the test suite or the calibration: the package is not part
of the default install, and the POC uses ``blind_watermark``.
"""

import numpy as np

from ..canon import check_rgb


class InvisibleWatermark:
    name = "invisible"

    def __init__(self):
        try:
            from imwatermark import WatermarkDecoder, WatermarkEncoder
        except ImportError as e:  # pragma: no cover - depends on the optional install
            raise RuntimeError("invisible-watermark is not installed; see py/requirements-optional.txt") from e
        self._encoder_cls = WatermarkEncoder
        self._decoder_cls = WatermarkDecoder

    def capacity(self, shape: tuple) -> int:
        h, w = shape[0], shape[1]
        if h < 256 or w < 256:
            return 0
        return (h // 8) * (w // 8)

    def embed(self, rgb: np.ndarray, bits: np.ndarray) -> np.ndarray:
        rgb = check_rgb(rgb)
        enc = self._encoder_cls()
        enc.set_watermark("bits", [int(b) for b in np.asarray(bits, dtype=bool)])
        out = enc.encode(np.ascontiguousarray(rgb[:, :, ::-1]), "dwtDctSvd")
        return np.ascontiguousarray(out[:, :, ::-1])

    def extract(self, rgb: np.ndarray, nbits: int) -> np.ndarray:
        rgb = check_rgb(rgb)
        if nbits > self.capacity(rgb.shape):
            return np.zeros(nbits, dtype=bool)
        dec = self._decoder_cls("bits", nbits)
        return np.asarray(dec.decode(np.ascontiguousarray(rgb[:, :, ::-1]), "dwtDctSvd"), dtype=bool)
