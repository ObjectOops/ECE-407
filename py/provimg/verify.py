"""Victor's verification: EXACT, PERCEPTUAL or NONE (spec §9).

Strong check (image + sidecar): recompute h_I from the pixels and check σ on
m = trunc_n H(06 ‖ h_I ‖ f). Success means these exact pixels were witnessed.

Robust check (image only, or a failed strong check): for each geometry
candidate, extract the watermark payload (ver, h_I, f, σ) and check σ on the
m rebuilt from the extracted h_I and f. For the first candidate whose
payload verifies, compare the extracted f with the pHash of the corrected
image: within τ is PERCEPTUAL ("looks like a witnessed image"); beyond τ is
NONE (a genuine watermark copied onto a different-looking image).

The signature check itself is injected (``SignatureCheck``) because all
cryptography lives in Haskell: natively it calls the ``prov`` executable,
in the browser the wasm module. It receives (h_I, f, σ) and returns whether
σ³ ≡ FDH_N(m) (mod N).

PERCEPTUAL is a strictly weaker claim than EXACT (spec §11.1); user
interfaces must show it differently.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Iterable, Optional

import numpy as np

from .canon import image_hash
from .geometry import Candidate, candidates
from .payload import Payload, Sidecar, decode_payload, payload_bits
from .phash import DEFAULT_TAU, fingerprint, hamming
from .watermark import Watermarker, default_watermarker

SignatureCheck = Callable[[bytes, bytes, bytes], bool]


class Outcome(str, Enum):
    EXACT = "EXACT"
    PERCEPTUAL = "PERCEPTUAL"
    NONE = "NONE"


@dataclass
class VerifyReport:
    outcome: Outcome
    steps: list = field(default_factory=list)
    candidate: Optional[str] = None   # the geometry correction that verified
    distance: Optional[int] = None    # pHash distance, robust check only
    candidates_tried: int = 0
    payload: Optional[Payload] = None  # the verified watermark payload, robust check only


def strong_check(rgb: np.ndarray, sidecar: Sidecar, check: SignatureCheck) -> bool:
    return check(image_hash(rgb), sidecar.f, sidecar.sigma)


def verify(
    rgb: np.ndarray,
    check: SignatureCheck,
    k: int,
    sidecar: Optional[Sidecar] = None,
    tau: int = DEFAULT_TAU,
    watermarker: Optional[Watermarker] = None,
    candidate_list: Optional[Iterable[Candidate]] = None,
) -> VerifyReport:
    """Verify an image (spec §9). k is the bit length of Alice's modulus."""
    report = VerifyReport(Outcome.NONE)
    log = report.steps.append

    if sidecar is not None:
        if strong_check(rgb, sidecar, check):
            log("strong check: σ verifies for h_I of these pixels and the sidecar's f")
            report.outcome = Outcome.EXACT
            return report
        log("strong check: σ does not verify for these pixels (they differ from the witnessed ones)")

    wm = watermarker or default_watermarker()
    nbits = payload_bits(k)
    for cand in candidate_list if candidate_list is not None else candidates(rgb.shape):
        report.candidates_tried += 1
        corrected = cand.apply(rgb)
        p = decode_payload(wm.extract(corrected, nbits), k)
        if not check(p.h_i, p.f, p.sigma):
            continue
        log(f"robust check: the watermark payload verifies after '{cand.name}' ({report.candidates_tried} candidates tried)")
        report.candidate = cand.name
        report.payload = p
        report.distance = hamming(p.f, fingerprint(corrected))
        if report.distance <= tau:
            log(f"pHash distance {report.distance} ≤ τ = {tau}: the image looks like the witnessed one")
            report.outcome = Outcome.PERCEPTUAL
        else:
            log(f"pHash distance {report.distance} > τ = {tau}: a genuine watermark on a different-looking image")
        return report

    log(f"robust check: no geometry candidate yields a verifying payload ({report.candidates_tried} tried)")
    return report
