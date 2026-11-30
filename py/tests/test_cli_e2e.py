"""End to end over TCP with the real ``prov`` executable (dev profile, IKNP).

Sets up Alice, one Charlie and the membership tree in a temporary
directory, starts ``prov alice-serve``, and signs images through
``provimg.cli`` (three issuances, about 10 s each). Skips when ``prov`` is not
built (``cabal build prov``).
"""

import json
import numpy as np
import pytest
from PIL import Image

from provimg import cli
from provimg.canon import to_rgb_array
from provimg.synthetic import synthetic_image
from provimg.verify import Outcome


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    try:
        prov = cli.Prov()
    except cli.ProvError as e:
        pytest.skip(str(e))
    d = tmp_path_factory.mktemp("world")
    with cli.local_world(prov, directory=d) as issuer:
        yield {"dir": d, "prov": prov, "issuer": issuer}


@pytest.fixture(scope="module")
def single(world):
    d = world["dir"]
    src = d / "photo.png"
    Image.fromarray(synthetic_image(21, 640, 480)).save(src)
    return cli.sign_image(src, d / "single", world["issuer"])


@pytest.fixture(scope="module")
def two_pass(world):
    d = world["dir"]
    src = d / "other.png"
    Image.fromarray(synthetic_image(22, 640, 480)).save(src)
    return cli.sign_image(src, d / "two", world["issuer"], two_pass=True)


def check(world, image, sidecar=None):
    return cli.verify_file(image, world["dir"] / "alice.pub.json", world["prov"], sidecar)


def test_original_with_its_sidecar_is_exact(world, single):
    assert check(world, single["image"], single["sidecar"]).outcome == Outcome.EXACT


def test_watermarked_copy_is_perceptual_even_with_the_sidecar(world, single):
    # Spec §8.1: with single-pass issuance I_w never verifies EXACT.
    assert check(world, single["watermarked"]).outcome == Outcome.PERCEPTUAL
    assert check(world, single["watermarked"], single["sidecar"]).outcome == Outcome.PERCEPTUAL


def test_tampered_pixels_or_a_moved_sidecar_are_not_exact(world, single):
    d = world["dir"]
    rgb = to_rgb_array(Image.open(single["image"])).copy()
    rgb[0:8, 0:8] = 255
    Image.fromarray(rgb).save(d / "tampered.png")
    assert check(world, d / "tampered.png", single["sidecar"]).outcome == Outcome.NONE
    Image.fromarray(synthetic_image(23, 640, 480)).save(d / "stranger.png")
    assert check(world, d / "stranger.png", single["sidecar"]).outcome == Outcome.NONE


def test_two_pass_gives_the_watermarked_copy_an_exact_sidecar(world, two_pass):
    assert check(world, two_pass["image"], two_pass["sidecar"]).outcome == Outcome.EXACT
    assert check(world, two_pass["watermarked"], two_pass["watermarked_sidecar"]).outcome == Outcome.EXACT
    assert check(world, two_pass["watermarked"]).outcome == Outcome.PERCEPTUAL
    side = json.loads(open(two_pass["watermarked_sidecar"]).read())
    assert side["ver"] == 2


def test_transplant_onto_a_different_image_is_none(world, single):
    d = world["dir"]
    Image.fromarray(synthetic_image(24, 640, 480)).save(d / "target.png")
    res = cli.transplant(single["watermarked"], d / "target.png", d / "target.wm.png", d / "alice.pub.json", world["prov"])
    assert res["source"].outcome == Outcome.PERCEPTUAL
    assert res["result"].outcome == Outcome.NONE and res["result"].distance > 12


def test_charlie_never_reuses_a_leaf(world, single, two_pass):
    state = json.loads((world["dir"] / "charlie.json").read_text())
    assert state["next_leaf"] == 3  # one single-pass and one two-pass issuance


def test_cli_entry_point_verify(world, single, capsys):
    assert cli.main(["verify", single["image"], "--sidecar", single["sidecar"], "--public", str(world["dir"] / "alice.pub.json"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["outcome"] == "EXACT"
