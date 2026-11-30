"""Canonical pixels, h_I, pHash, payload encoding, and the image test vectors."""

import hashlib
import io
import json
from pathlib import Path

import numpy as np
import pytest
from PIL import Image

from provimg.canon import canonical_pixels, image_hash, to_rgb_array
from provimg.payload import (
    Payload,
    Sidecar,
    VER_SINGLE_PASS,
    decode_payload,
    encode_payload,
    payload_bits,
)
from provimg.phash import fingerprint, hamming
from provimg.synthetic import synthetic_image

VECTORS = Path(__file__).resolve().parents[2] / "testvectors"


def test_canonical_pixels_match_the_haskell_vectors():
    """hash.json was written by Haskell from hand-built canonical pixel strings."""
    cases = json.loads((VECTORS / "hash.json").read_text())["image_hash"]
    images = [np.array([[[255, 0, 0]]], dtype=np.uint8), np.array([[[1, 2, 3], [4, 5, 6]]], dtype=np.uint8)]
    for rgb, case in zip(images, cases):
        assert canonical_pixels(rgb).hex() == case["canonical_pixels"]
        assert image_hash(rgb).hex() == case["h_i"]


def test_canonical_layout_is_width_then_height_row_major():
    rgb = np.zeros((2, 3, 3), dtype=np.uint8)  # height 2, width 3
    rgb[0, 1] = (7, 8, 9)
    c = canonical_pixels(rgb)
    assert c[:4] == b"PXL1" and c[4:8] == (3).to_bytes(4, "big") and c[8:12] == (2).to_bytes(4, "big") and c[12] == 3
    assert c[13 + 3 : 13 + 6] == bytes([7, 8, 9])


def test_metadata_and_lossless_reencoding_do_not_change_h_i():
    rgb = synthetic_image(3, 64, 48)
    reference = image_hash(rgb)
    for fmt, kwargs in [("PNG", {}), ("PNG", {"compress_level": 9}), ("BMP", {}), ("TIFF", {})]:
        buf = io.BytesIO()
        img = Image.fromarray(rgb)
        if fmt == "PNG":
            from PIL.PngImagePlugin import PngInfo

            info = PngInfo()
            info.add_text("Comment", "metadata does not matter")
            kwargs = dict(kwargs, pnginfo=info)
        img.save(buf, fmt, **kwargs)
        assert image_hash(to_rgb_array(Image.open(io.BytesIO(buf.getvalue())))) == reference


def test_alpha_is_dropped_and_greyscale_expanded():
    rgba = Image.new("RGBA", (2, 1), (10, 20, 30, 0))
    assert image_hash(to_rgb_array(rgba)) == image_hash(np.array([[[10, 20, 30], [10, 20, 30]]], dtype=np.uint8))
    grey = Image.new("L", (1, 1), 77)
    assert to_rgb_array(grey).tolist() == [[[77, 77, 77]]]


def test_one_changed_pixel_changes_h_i():
    rgb = synthetic_image(4, 64, 48)
    other = rgb.copy()
    other[10, 10, 0] ^= 1
    assert image_hash(rgb) != image_hash(other)


def test_phash_is_8_bytes_and_tolerates_small_changes_but_not_different_images():
    a = synthetic_image(1)
    noisy = np.clip(a.astype(int) + np.random.default_rng(0).integers(-6, 7, a.shape), 0, 255).astype(np.uint8)
    b = synthetic_image(2)
    assert len(fingerprint(a)) == 8
    assert hamming(fingerprint(a), fingerprint(noisy)) <= 4
    assert hamming(fingerprint(a), fingerprint(b)) > 16


def test_payload_round_trip_and_sizes():
    assert payload_bits(128) == 456 and payload_bits(512) == 840 and payload_bits(2048) == 2376
    p = Payload(VER_SINGLE_PASS, bytes(range(32)), bytes(range(8)), bytes(range(16)))
    bits = encode_payload(p, 128)
    assert bits.size == 456 and bits[:8].tolist() == [False] * 7 + [True]
    assert decode_payload(bits, 128) == p


def test_sidecar_json_round_trip_and_validation():
    s = Sidecar(VER_SINGLE_PASS, bytes(8), bytes(range(16)))
    assert Sidecar.from_json(s.to_json()) == s
    assert json.loads(s.to_json()) == {"ver": 1, "f": "00" * 8, "sigma": bytes(range(16)).hex()}
    with pytest.raises(ValueError):
        Sidecar.from_json('{"ver": 1, "f": "00", "sigma": ""}')
    with pytest.raises(ValueError):
        Sidecar.from_json('{"ver": 9, "f": "0000000000000000", "sigma": ""}')


def test_image_test_vector():
    """testvectors/image.json and image.png (written by `python -m provimg testvectors`)."""
    v = json.loads((VECTORS / "image.json").read_text())
    rgb = to_rgb_array(Image.open(VECTORS / v["file"]))
    assert rgb.shape == (v["height"], v["width"], 3)
    assert image_hash(rgb).hex() == v["h_i"]
    assert fingerprint(rgb).hex() == v["f"]
    assert hashlib.sha256(canonical_pixels(rgb)).hexdigest() == v["canonical_pixels_sha256"]
    # The PNG holds exactly the synthetic image it was generated from.
    assert np.array_equal(rgb, synthetic_image(v["synthetic_seed"], v["width"], v["height"]))
