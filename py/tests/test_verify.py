"""Watermark round trips, the geometry search, and EXACT / PERCEPTUAL / NONE (spec §9).

Signatures come from the test-only reference RSA-FDH in reference.py.
"""

import cv2
import numpy as np
import pytest

from provimg.canon import image_hash
from provimg.geometry import candidates, resize, rotate
from provimg.payload import Payload, Sidecar, VER_SINGLE_PASS, encode_payload, payload_bits
from provimg.phash import fingerprint
from provimg.synthetic import synthetic_image
from provimg.verify import Outcome, verify
from provimg.watermark.blind import BlindWatermark

from .reference import RefKey

WM = BlindWatermark()


@pytest.fixture(scope="module")
def key():
    return RefKey("dev")


@pytest.fixture(scope="module")
def signed(key):
    """A signed 640×480 image: (I, sidecar, I_w) as in spec §8, single-pass."""
    img = synthetic_image(11, 640, 480)
    h_i, f = image_hash(img), fingerprint(img)
    sigma = key.sign(h_i, f)
    watermarked = WM.embed(img, encode_payload(Payload(VER_SINGLE_PASS, h_i, f, sigma), key.k))
    return img, Sidecar(VER_SINGLE_PASS, f, sigma), watermarked


@pytest.mark.parametrize("k", [128, 512])
def test_watermark_round_trip_is_exact(k):
    img = synthetic_image(5, 480, 360)
    bits = np.random.default_rng(k).integers(0, 2, payload_bits(k)).astype(bool)
    out = WM.embed(img, bits)
    assert out.dtype == np.uint8 and out.shape == img.shape
    assert np.array_equal(WM.extract(out, bits.size), bits)
    psnr = 10 * np.log10(255**2 / np.mean((out.astype(float) - img) ** 2))
    assert psnr > 30, f"watermark too visible: PSNR {psnr:.1f} dB"


def test_watermark_refuses_payloads_that_do_not_fit():
    with pytest.raises(ValueError):
        WM.embed(synthetic_image(1, 64, 64), np.zeros(456, dtype=bool))


def test_candidates_start_with_identity_then_nearest_sizes():
    names = [c.name for c in candidates((480, 640, 3))]
    assert names[0] == "identity"
    assert names[1] in ("resize to 600×450", "resize to 720×540")
    assert "rotate by +3°" in names and "rotate by -5°" in names


def test_exact_with_sidecar(key, signed):
    img, sidecar, _ = signed
    r = verify(img, key.check, key.k, sidecar=sidecar)
    assert r.outcome == Outcome.EXACT and r.candidates_tried == 0


def test_tampered_pixels_with_the_original_sidecar_are_not_exact(key, signed):
    img, sidecar, _ = signed
    tampered = img.copy()
    tampered[100:110, 100:110] = 0
    r = verify(tampered, key.check, key.k, sidecar=sidecar)
    assert r.outcome == Outcome.NONE  # no watermark in I itself


def test_watermarked_copy_is_perceptual_not_exact(key, signed):
    _, sidecar, watermarked = signed
    r = verify(watermarked, key.check, key.k, sidecar=sidecar)
    assert r.outcome == Outcome.PERCEPTUAL  # spec §8.1: I_w never verifies EXACT
    assert r.candidate == "identity"


def test_jpeg_reencoded_copy_is_perceptual(key, signed):
    _, _, watermarked = signed
    ok, enc = cv2.imencode(".jpg", watermarked[:, :, ::-1], [cv2.IMWRITE_JPEG_QUALITY, 90])
    jpeg = np.ascontiguousarray(cv2.imdecode(enc, cv2.IMREAD_COLOR)[:, :, ::-1])
    assert verify(jpeg, key.check, key.k).outcome == Outcome.PERCEPTUAL


def test_geometry_search_undoes_a_downscale(key, signed):
    _, _, watermarked = signed
    small = resize(watermarked, 600, 450)  # a "platform" downscale to a listed size
    r = verify(small, key.check, key.k)
    assert r.outcome == Outcome.PERCEPTUAL and r.candidate == "resize to 640×480"


def test_geometry_search_undoes_a_small_rotation(key, signed):
    _, _, watermarked = signed
    r = verify(rotate(watermarked, -2), key.check, key.k)
    assert r.outcome == Outcome.PERCEPTUAL and r.candidate == "rotate by +2°"


@pytest.mark.parametrize(
    "edit, expected",
    [
        (lambda img: np.rot90(img, -1), "rotate by +90°"),
        (lambda img: np.rot90(img, 2), "rotate by 180°"),
        (lambda img: np.rot90(img, 1), "rotate by -90°"),
        (lambda img: img[:, ::-1], "flip left-right"),
        (lambda img: img[::-1], "flip top-bottom"),
        (lambda img: img.transpose(1, 0, 2), "flip about the main diagonal"),
        (lambda img: np.rot90(img, 2).transpose(1, 0, 2), "flip about the other diagonal"),
    ],
)
def test_geometry_search_undoes_quarter_turns_and_flips(key, signed, edit, expected):
    _, _, watermarked = signed
    r = verify(np.ascontiguousarray(edit(watermarked)), key.check, key.k)
    assert r.outcome == Outcome.PERCEPTUAL and r.candidate == expected
    assert r.distance == 0  # the correction is exact, so the pHash matches


def test_payload_copied_onto_a_different_looking_image_is_none(key, signed):
    img, sidecar, _ = signed
    other = synthetic_image(12, 640, 480)
    payload = Payload(VER_SINGLE_PASS, image_hash(img), sidecar.f, sidecar.sigma)
    transplanted = WM.embed(other, encode_payload(payload, key.k))
    r = verify(transplanted, key.check, key.k)
    assert r.outcome == Outcome.NONE
    assert r.distance is not None and r.distance > 10  # σ verified, but the pHash is far


def test_unsigned_image_is_none(key):
    r = verify(synthetic_image(13, 320, 240), key.check, key.k)
    assert r.outcome == Outcome.NONE and r.candidates_tried > 10


def test_vectorised_extraction_agrees_with_the_library():
    rng = np.random.default_rng(7)
    for seed, (w, h) in [(1, (640, 480)), (2, (333, 251))]:
        img = resize(synthetic_image(seed), w, h)
        marked = WM.embed(img, rng.integers(0, 2, 456).astype(bool))
        for im in (marked, img, rotate(marked, 3)):
            assert np.array_equal(WM.extract(im, 456), WM.extract_reference(im, 456))
