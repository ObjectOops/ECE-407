"""End-to-end checks on real photos, if any are present (scripts/fetch-photos.sh).

The photos are not committed, so these tests skip when py/tests/data/photos/
is empty. The synthetic-image tests cover the same code paths regardless.
"""

from pathlib import Path

import pytest

from provimg.calibrate import TRANSFORMS
from provimg.canon import image_hash
from provimg.cli import load_photos
from provimg.payload import Payload, Sidecar, VER_SINGLE_PASS, encode_payload
from provimg.phash import fingerprint
from provimg.verify import Outcome, verify
from provimg.watermark.blind import BlindWatermark

from .reference import RefKey

PHOTOS = Path(__file__).parent / "data" / "photos"
SAMPLE = 4


@pytest.fixture(scope="module")
def photos():
    loaded = load_photos(PHOTOS, max_side=640) if PHOTOS.is_dir() else {}
    if not loaded:
        pytest.skip("no photos in py/tests/data/photos (run scripts/fetch-photos.sh)")
    return dict(list(sorted(loaded.items()))[:SAMPLE])


@pytest.mark.parametrize("transform", ["none", "jpeg 75", "downscale to 640 px", "rotate 2°"])
def test_signed_photos_verify_after_common_transformations(photos, transform):
    key = RefKey("poc")
    wm = BlindWatermark()
    for name, img in photos.items():
        h_i, f = image_hash(img), fingerprint(img)
        sigma = key.sign(h_i, f)
        assert verify(img, key.check, key.k, sidecar=Sidecar(VER_SINGLE_PASS, f, sigma)).outcome == Outcome.EXACT
        marked = wm.embed(img, encode_payload(Payload(VER_SINGLE_PASS, h_i, f, sigma), key.k))
        report = verify(TRANSFORMS[transform](marked), key.check, key.k)
        assert report.outcome == Outcome.PERCEPTUAL, f"{name} after {transform}: {report.steps}"
