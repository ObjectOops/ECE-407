"""Sidecar and watermark payload encoding: ver, h_I, f and sigma (spec §8).

Sidecar S = {ver, f, σ}: a small JSON file next to the image (schema in
``schemas/sidecar.schema.json``), with f and σ as lowercase hex. σ is the
signature as big-endian bytes, ⌈k/8⌉ of them for a k-bit modulus.

Watermark payload P = ver ‖ h_I ‖ f ‖ σ, as a bit string, most significant
bit first: 8 + 256 + 64 + k bits (456 for ``dev``, 840 for ``poc``,
2376 for ``full``).

``ver`` records the issuance option (spec §8.2): 1 single-pass, 2 two-pass.
"""

import json
from dataclasses import dataclass

import numpy as np

VER_SINGLE_PASS = 1
VER_TWO_PASS = 2
VERSIONS = (VER_SINGLE_PASS, VER_TWO_PASS)

HASH_BYTES = 32
FINGERPRINT_BYTES = 8


def signature_bytes(k: int) -> int:
    return (k + 7) // 8


def payload_bits(k: int) -> int:
    """|P| for a k-bit modulus."""
    return 8 * (1 + HASH_BYTES + FINGERPRINT_BYTES + signature_bytes(k))


@dataclass(frozen=True)
class Sidecar:
    ver: int
    f: bytes
    sigma: bytes

    def __post_init__(self):
        if self.ver not in VERSIONS:
            raise ValueError(f"unknown sidecar version {self.ver}")
        if len(self.f) != FINGERPRINT_BYTES:
            raise ValueError("f must be 8 bytes")

    def to_json(self) -> str:
        return json.dumps({"ver": self.ver, "f": self.f.hex(), "sigma": self.sigma.hex()}, indent=2) + "\n"

    @staticmethod
    def from_json(text: str) -> "Sidecar":
        obj = json.loads(text)
        if set(obj) != {"ver", "f", "sigma"}:
            raise ValueError("a sidecar has exactly the keys ver, f and sigma")
        return Sidecar(int(obj["ver"]), bytes.fromhex(obj["f"]), bytes.fromhex(obj["sigma"]))


@dataclass(frozen=True)
class Payload:
    ver: int
    h_i: bytes
    f: bytes
    sigma: bytes


def encode_payload(p: Payload, k: int) -> np.ndarray:
    """P as a bool array of payload_bits(k) bits."""
    if len(p.h_i) != HASH_BYTES or len(p.f) != FINGERPRINT_BYTES or len(p.sigma) != signature_bytes(k):
        raise ValueError("payload fields have the wrong sizes for this k")
    data = bytes([p.ver]) + p.h_i + p.f + p.sigma
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8)).astype(bool)


def decode_payload(bits: np.ndarray, k: int) -> Payload:
    """Parse extracted bits. Never fails on content: a wrong geometry guess
    gives garbage fields, which the signature check then rejects."""
    bits = np.asarray(bits, dtype=bool)
    if bits.size != payload_bits(k):
        raise ValueError(f"expected {payload_bits(k)} bits, got {bits.size}")
    data = np.packbits(bits).tobytes()
    h_end = 1 + HASH_BYTES
    f_end = h_end + FINGERPRINT_BYTES
    return Payload(ver=data[0], h_i=data[1:h_end], f=data[h_end:f_end], sigma=data[f_end:])
