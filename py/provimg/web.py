"""Entry points for the web demo (``web/worker.js``), which runs this package
under Pyodide.

Pure functions on bytes and arrays: no files or processes (only cli.py and
__main__.py may touch those). The worker keeps the returned arrays as Pyodide
proxies and passes them back in. The signature check is a JavaScript function
taking hex strings (``h_i``, ``f``, ``σ``) that calls the Haskell wasm
module synchronously; ``hex_check`` adapts it to ``verify.SignatureCheck``.

Byte values going back to JavaScript are hex strings; images go back as PNG
bytes.
"""

import io
from typing import Callable, Optional

import numpy as np
from PIL import Image

from . import attacks
from .canon import image_hash, to_rgb_array
from .geometry import resize
from .payload import Payload, Sidecar, encode_payload, payload_bits
from .phash import DEFAULT_TAU, fingerprint
from .synthetic import synthetic_image
from .verify import SignatureCheck, VerifyReport, verify
from .watermark import default_watermarker

# Images to be signed are downscaled to at most this long side, because
# watermarking under Pyodide is slow.
MAX_SIDE = 1024

SAMPLE_SIZE = (640, 480)


def hex_check(js_check: Callable[[str, str, str], bool]) -> SignatureCheck:
    """Adapt a JavaScript check taking hex strings to (bytes, bytes, bytes) -> bool."""
    return lambda h_i, f, sigma: bool(js_check(h_i.hex(), f.hex(), sigma.hex()))


def _as_bytes(data) -> bytes:
    # A JavaScript Uint8Array arrives as a Pyodide proxy with to_bytes().
    return data.to_bytes() if hasattr(data, "to_bytes") else bytes(data)


def load_image(data, max_side: Optional[int] = MAX_SIDE) -> tuple:
    """Decode PNG/JPEG/... bytes to RGB, downscaling so the long side is at
    most max_side (None or 0 keeps the size). Returns (rgb, sizes)."""
    rgb = to_rgb_array(Image.open(io.BytesIO(_as_bytes(data))))
    h, w = rgb.shape[:2]
    info = {"original_width": w, "original_height": h, "downscaled": False}
    if max_side and max(h, w) > max_side:
        scale = max_side / max(h, w)
        rgb = resize(rgb, max(1, round(w * scale)), max(1, round(h * scale)))
        info["downscaled"] = True
    info["width"], info["height"] = rgb.shape[1], rgb.shape[0]
    return rgb, info


def sample_image(seed: int) -> tuple:
    """A deterministic synthetic image (synthetic.py). Returns (rgb, sizes)."""
    w, h = SAMPLE_SIZE
    return synthetic_image(seed, w, h), {"width": w, "height": h, "original_width": w, "original_height": h, "downscaled": False}


def png_bytes(rgb: np.ndarray) -> bytes:
    buf = io.BytesIO()
    Image.fromarray(rgb).save(buf, format="PNG")
    return buf.getvalue()


def hash_and_fingerprint(rgb: np.ndarray) -> dict:
    """What Charlie computes from the pixels (spec §5): h_I and f, in hex."""
    return {"h_i": image_hash(rgb).hex(), "f": fingerprint(rgb).hex()}


def watermark_capacity_ok(rgb: np.ndarray, k: int) -> bool:
    return payload_bits(k) <= default_watermarker().capacity(rgb.shape)


def embed(rgb: np.ndarray, ver: int, h_i: str, f: str, sigma: str, k: int) -> np.ndarray:
    """I_w = Embed(I, P) with P = ver ‖ h_I ‖ f ‖ σ (spec §8)."""
    p = Payload(ver, bytes.fromhex(h_i), bytes.fromhex(f), bytes.fromhex(sigma))
    return default_watermarker().embed(rgb, encode_payload(p, k))


def sidecar_json(ver: int, f: str, sigma: str) -> str:
    return Sidecar(ver, bytes.fromhex(f), bytes.fromhex(sigma)).to_json()


def parse_sidecar(text: str) -> dict:
    s = Sidecar.from_json(text)
    return {"ver": s.ver, "f": s.f.hex(), "sigma": s.sigma.hex()}


def _report(r: VerifyReport) -> dict:
    out = {
        "outcome": r.outcome.value,
        "steps": list(r.steps),
        "candidate": r.candidate,
        "distance": r.distance,
        "candidates_tried": r.candidates_tried,
        "tau": DEFAULT_TAU,
        "payload": None,
    }
    if r.payload is not None:
        p = r.payload
        out["payload"] = {"ver": p.ver, "h_i": p.h_i.hex(), "f": p.f.hex(), "sigma": p.sigma.hex()}
    return out


def verify_image(rgb: np.ndarray, js_check, k: int, sidecar_text: Optional[str] = None) -> dict:
    """Victor's verification (spec §9), plus h of the pixels for display."""
    side = Sidecar.from_json(sidecar_text) if sidecar_text else None
    out = _report(verify(rgb, hex_check(js_check), k, sidecar=side))
    out["h"] = image_hash(rgb).hex()
    return out


def transplant(source: np.ndarray, target: np.ndarray, js_check, k: int) -> tuple:
    """Copy the source's verified watermark payload onto the target and
    verify the result (the attacker's tools are public, spec §11.1).
    Returns (reports, the forged image or None)."""
    found = verify(source, hex_check(js_check), k)
    out = {"source": _report(found), "result": None}
    if found.payload is None:
        return out, None
    forged = default_watermarker().embed(target, encode_payload(found.payload, k))
    out["result"] = _report(verify(forged, hex_check(js_check), k))
    out["result"]["h"] = image_hash(forged).hex()
    return out, forged


# Image-level adversary scenarios (attacks.py) ----------------------------------------


def attack_list() -> list:
    return [{"id": s.id, "title": s.title, "description": s.description, "expected": s.expected} for s in attacks.SCENARIOS]


def attack_context(original: np.ndarray, sidecar_text: str, watermarked: np.ndarray, js_check, k: int) -> attacks.Signed:
    """A signed image as published, and an unrelated image of the same size."""
    h, w = original.shape[:2]
    return attacks.Signed(
        original=original,
        sidecar=Sidecar.from_json(sidecar_text),
        watermarked=watermarked,
        other=synthetic_image(32, w, h),
        k=k,
        check=hex_check(js_check),
    )


def run_attack(ctx: attacks.Signed, scenario_id: str, log) -> dict:
    result, ok = attacks.run_scenario(ctx, attacks.find(scenario_id), lambda line: log(line))
    return {"ok": ok, "result": f"{result.outcome}: {result.summary}"}
