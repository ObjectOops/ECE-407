"""Victor's image-level scenarios (attacks.py): each outcome must match its expectation.

Signatures come from the test-only reference RSA-FDH (reference.py), so
these run without the prov executable.
"""

import pytest

from provimg import attacks
from provimg.canon import image_hash
from provimg.payload import Payload, Sidecar, VER_SINGLE_PASS, encode_payload
from provimg.phash import fingerprint
from provimg.synthetic import synthetic_image
from provimg.watermark import default_watermarker

from .reference import RefKey


@pytest.fixture(scope="module")
def signed():
    key = RefKey("dev")
    img = synthetic_image(31, 640, 480)
    h_i, f = image_hash(img), fingerprint(img)
    sigma = key.sign(h_i, f)
    marked = default_watermarker().embed(img, encode_payload(Payload(VER_SINGLE_PASS, h_i, f, sigma), key.k))
    return attacks.Signed(img, Sidecar(VER_SINGLE_PASS, f, sigma), marked, synthetic_image(32, 640, 480), key.k, key.check)


@pytest.mark.parametrize("scenario", attacks.SCENARIOS, ids=lambda s: s.id)
def test_scenario_outcome_matches_expectation(signed, scenario):
    lines = []
    result, ok = attacks.run_scenario(signed, scenario, lines.append)
    assert ok, "\n".join(lines)


def test_perceptual_copy_is_a_known_limitation(signed):
    result, _ = attacks.run_scenario(signed, attacks.find("victor-perceptual-copy"), lambda _: None)
    assert result.outcome == attacks.SUCCEEDED
