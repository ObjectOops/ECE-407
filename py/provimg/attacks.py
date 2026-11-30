"""Image-level adversary scenarios: pixel tampering, sidecar transplant, and the
perceptual copy attack (spec §11.1). Produces the inputs; verification decides the outcome.

The protocol-level scenarios (malicious Alice or Bob) are in Haskell
(``hs/prov-adversary``, ``prov attack``). These are Victor's view: someone
takes a signed image and tries to pass off something else as witnessed.
Each scenario builds its manipulated image with the attacker's tools (the
public watermark and pHash) and then runs normal verification (verify.py);
the outcome is whatever verification reports.

Pure functions only (no files or processes), so the web demo can run them
under Pyodide. The CLI (``python -m provimg attack``) supplies a signed image.
"""

from dataclasses import dataclass
from typing import Callable, List, Optional

import numpy as np

from .payload import Sidecar, encode_payload
from .phash import DEFAULT_TAU
from .verify import Outcome, SignatureCheck, VerifyReport, verify
from .watermark import Watermarker, default_watermarker

Log = Callable[[str], None]

DEFENDED = "defended"
SUCCEEDED = "attack succeeded"


@dataclass
class Signed:
    """A signed image as published (spec §8), plus an unrelated image for the attacker."""

    original: np.ndarray       # I
    sidecar: Sidecar           # S = {ver, f, σ} for I
    watermarked: np.ndarray    # I_w, carrying P = ver ‖ h_I ‖ f ‖ σ
    other: np.ndarray          # a different-looking image of the same size
    k: int                     # Alice's modulus size
    check: SignatureCheck
    tau: int = DEFAULT_TAU
    watermarker: Optional[Watermarker] = None

    def wm(self) -> Watermarker:
        return self.watermarker or default_watermarker()

    def verify(self, rgb: np.ndarray, sidecar: Optional[Sidecar] = None) -> VerifyReport:
        return verify(rgb, self.check, self.k, sidecar=sidecar, tau=self.tau, watermarker=self.wm())


@dataclass(frozen=True)
class Result:
    outcome: str  # DEFENDED or SUCCEEDED
    summary: str


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    description: str
    expected: str  # "defended", or "known limitation §11.x"
    run: Callable[[Signed, Log], Result]


def _report(log: Log, r: VerifyReport) -> None:
    for step in r.steps:
        log(f"  {step}")
    log(f"  verification result: {r.outcome.value}")


def _recover_payload(ctx: Signed, log: Log):
    """The attacker reads the public payload P from the watermarked copy."""
    r = ctx.verify(ctx.watermarked)
    if r.payload is None:
        raise RuntimeError("the watermarked copy carries no verifying payload")
    log("The attacker extracts the public payload P = ver ‖ h_I ‖ f ‖ σ from the watermarked copy.")
    return r.payload


def tampered_pixels(ctx: Signed, log: Log) -> Result:
    edited = ctx.original.copy()
    h, w = edited.shape[:2]
    edited[h // 3 : h // 3 + 12, w // 3 : w // 3 + 12] = 0
    log("A 12×12 black square is painted into the original; the original sidecar is kept.")
    r = ctx.verify(edited, ctx.sidecar)
    _report(log, r)
    if r.outcome == Outcome.EXACT:
        return Result(SUCCEEDED, "tampered pixels verified EXACT")
    return Result(DEFENDED, f"h_I of the new pixels differs, so σ does not verify: {r.outcome.value}, not EXACT")


def moved_sidecar(ctx: Signed, log: Log) -> Result:
    log("The sidecar of the signed image is attached to a different image.")
    r = ctx.verify(ctx.other, ctx.sidecar)
    _report(log, r)
    if r.outcome == Outcome.EXACT:
        return Result(SUCCEEDED, "an unrelated image verified EXACT")
    return Result(DEFENDED, f"σ covers the original's h_I only: {r.outcome.value}")


def watermark_transplant(ctx: Signed, log: Log) -> Result:
    payload = _recover_payload(ctx, log)
    forged = ctx.wm().embed(ctx.other, encode_payload(payload, ctx.k))
    log("P is embedded into a different-looking image.")
    r = ctx.verify(forged)
    _report(log, r)
    if r.outcome == Outcome.NONE:
        return Result(DEFENDED, f"σ verifies, but the pHash distance {r.distance} exceeds τ = {ctx.tau}: NONE")
    return Result(SUCCEEDED, f"the transplanted watermark verified {r.outcome.value}")


def perceptual_copy(ctx: Signed, log: Log) -> Result:
    payload = _recover_payload(ctx, log)
    edited = ctx.original.copy()
    h, w = edited.shape[:2]
    ph, pw = int(h * 0.245), int(w * 0.245)  # about 6% of the area
    y, x = h // 2 - ph // 2, w // 2 - pw // 2
    edited[y : y + ph, x : x + pw] = ctx.other[y : y + ph, x : x + pw]
    log(f"The attacker replaces the centre of the image ({pw}×{ph} pixels, about 6%) with other content,")
    log("a light enough edit to keep the pHash close, then embeds P into the edited image.")
    forged = ctx.wm().embed(edited, encode_payload(payload, ctx.k))
    r = ctx.verify(forged)
    _report(log, r)
    if r.outcome == Outcome.PERCEPTUAL:
        return Result(SUCCEEDED, f"an edited image verified PERCEPTUAL (pHash distance {r.distance} ≤ τ = {ctx.tau}); only EXACT is cryptographic")
    return Result(DEFENDED, f"the edited image verified {r.outcome.value}")


SCENARIOS: List[Scenario] = [
    Scenario("victor-tampered-pixels", "Tampered pixels with the original sidecar",
             "Change a few pixels of a signed image and keep its sidecar.", DEFENDED, tampered_pixels),
    Scenario("victor-moved-sidecar", "Sidecar moved onto a different image",
             "Attach a signed image's sidecar to another image.", DEFENDED, moved_sidecar),
    Scenario("victor-watermark-transplant", "Watermark copied onto a different-looking image",
             "Extract the public payload and embed it into an unrelated image.", DEFENDED, watermark_transplant),
    Scenario("victor-perceptual-copy", "Perceptual copy attack: a light edit keeps PERCEPTUAL",
             "Edit part of a signed image, keep its pHash within τ, and copy the payload onto it (spec §11.1).",
             "known limitation §11.1", perceptual_copy),
]


def find(scenario_id: str) -> Scenario:
    for s in SCENARIOS:
        if s.id == scenario_id:
            return s
    raise KeyError(scenario_id)


def run_scenario(ctx: Signed, s: Scenario, log: Log):
    """Run one scenario; returns (result, whether it matches the expectation)."""
    log(f"== {s.id}: {s.title} [Victor, expected: {s.expected}]")
    log(s.description)
    result = s.run(ctx, lambda line: log("  " + line))
    ok = (result.outcome == DEFENDED) == (s.expected == DEFENDED)
    log(f"  {'as expected' if ok else 'UNEXPECTED'}, {result.outcome}: {result.summary}")
    return result, ok
