"""Deterministic synthetic test images (for tests, test vectors and demos).

Each image is a smooth colour gradient with random shapes and mild noise,
fully determined by its seed, so different seeds give different-looking
images and the same seed always gives the same pixels. Watermarks need some
texture: perfectly flat regions carry them poorly (spec §12.2).
"""

import cv2
import numpy as np


def synthetic_image(seed: int, width: int = 320, height: int = 240) -> np.ndarray:
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:height, 0:width].astype(np.float32)
    c0, c1 = rng.uniform(0, 255, 3), rng.uniform(0, 255, 3)
    angle = rng.uniform(0, np.pi)
    t = (np.cos(angle) * x / width + np.sin(angle) * y / height + 1) / 2
    img = (c0[None, None, :] * (1 - t[..., None]) + c1[None, None, :] * t[..., None]).astype(np.float32)
    img = np.ascontiguousarray(img)
    for _ in range(int(rng.integers(6, 12))):
        colour = tuple(float(v) for v in rng.uniform(0, 255, 3))
        cx, cy = int(rng.integers(0, width)), int(rng.integers(0, height))
        size = int(rng.integers(min(width, height) // 12, min(width, height) // 3))
        if rng.random() < 0.5:
            cv2.circle(img, (cx, cy), size, colour, thickness=-1)
        else:
            cv2.rectangle(img, (cx - size, cy - size // 2), (cx + size, cy + size // 2), colour, thickness=-1)
    img += rng.normal(0, 8, img.shape).astype(np.float32)
    return np.ascontiguousarray(np.clip(np.rint(img), 0, 255).astype(np.uint8))
