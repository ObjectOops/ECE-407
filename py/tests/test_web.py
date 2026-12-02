"""The web demo's entry points (provimg.web), run natively.

The worker passes a JavaScript check taking hex strings; here a Python
function with the same shape stands in for it, backed by the test-only
reference RSA-FDH in reference.py.
"""

import io
import json

import numpy as np
import pytest
from PIL import Image

from provimg import web
from provimg.synthetic import synthetic_image

from .reference import RefKey


@pytest.fixture(scope="module")
def key():
    return RefKey("dev")


@pytest.fixture(scope="module")
def hex_check(key):
    return lambda h, f, s: key.check(bytes.fromhex(h), bytes.fromhex(f), bytes.fromhex(s))


@pytest.fixture(scope="module")
def signed(key):
    """Bob's single-pass outputs for a sample image, as the worker builds them."""
    rgb, _ = web.sample_image(7)
    hf = web.hash_and_fingerprint(rgb)
    sigma = key.sign(bytes.fromhex(hf["h_i"]), bytes.fromhex(hf["f"])).hex()
    marked = web.embed(rgb, 1, hf["h_i"], hf["f"], sigma, key.k)
    return rgb, web.sidecar_json(1, hf["f"], sigma), marked


def test_load_image_downscales_and_keeps_pixels():
    big = synthetic_image(3, 1600, 1200)
    buf = io.BytesIO()
    Image.fromarray(big).save(buf, format="PNG")
    rgb, info = web.load_image(buf.getvalue())
    assert info["downscaled"] and (info["width"], info["height"]) == (1024, 768)
    rgb, info = web.load_image(buf.getvalue(), 0)
    assert not info["downscaled"] and np.array_equal(rgb, big)


def test_png_round_trip_keeps_the_hash(signed):
    rgb, _, _ = signed
    back, _ = web.load_image(web.png_bytes(rgb), 0)
    assert web.hash_and_fingerprint(back) == web.hash_and_fingerprint(rgb)


def test_verify_outcomes(signed, hex_check, key):
    rgb, sidecar, marked = signed
    assert web.verify_image(rgb, hex_check, key.k, sidecar)["outcome"] == "EXACT"
    rep = web.verify_image(marked, hex_check, key.k)
    assert rep["outcome"] == "PERCEPTUAL" and rep["payload"]["sigma"] == json.loads(sidecar)["sigma"]
    assert web.verify_image(synthetic_image(8, 640, 480), hex_check, key.k)["outcome"] == "NONE"


def test_transplant_onto_a_different_image_gives_none(signed, hex_check, key):
    _, _, marked = signed
    target, _ = web.sample_image(9)
    reports, forged = web.transplant(marked, target, hex_check, key.k)
    assert forged is not None and reports["source"]["payload"] is not None
    assert reports["result"]["outcome"] == "NONE" and reports["result"]["distance"] > reports["result"]["tau"]


def test_transplant_without_a_watermark_returns_nothing(hex_check, key):
    reports, forged = web.transplant(synthetic_image(10, 640, 480), synthetic_image(11, 640, 480), hex_check, key.k)
    assert forged is None and reports["result"] is None


def test_attack_scenarios_run(signed, hex_check, key):
    rgb, sidecar, marked = signed
    ctx = web.attack_context(rgb, sidecar, marked, hex_check, key.k)
    ids = [s["id"] for s in web.attack_list()]
    lines = []
    for scenario_id in ids:
        assert web.run_attack(ctx, scenario_id, lines.append)["ok"], scenario_id
    assert lines
