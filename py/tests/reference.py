"""Test-only reference RSA-FDH (spec §3.3, §3.5) with the committed test key.

The real signature check lives in Haskell (``prov``); these tests need one
without building it, so they use a few lines of Python that follow SPEC.md
and are checked against the Haskell test vectors (test_vectors_crosscheck.py).
The key in testvectors/rsa.*.json is a published **test key**.
"""

import hashlib
import json
from pathlib import Path

VECTORS = Path(__file__).resolve().parents[2] / "testvectors"

PROFILES = {"dev": {"k": 128, "n": 32}, "poc": {"k": 512, "n": 128}}


def fdh(k: int, m: bytes) -> int:
    blocks = (k - 1 + 255) // 256
    stream = b"".join(hashlib.sha256(bytes([0x05]) + m + bytes([c])).digest() for c in range(blocks))
    return int.from_bytes(stream, "big") >> (8 * len(stream) - (k - 1))


def message_digest(n: int, h_i: bytes, f: bytes) -> bytes:
    return hashlib.sha256(bytes([0x06]) + h_i + f).digest()[: n // 8]


class RefKey:
    def __init__(self, profile: str = "dev"):
        v = json.loads((VECTORS / f"rsa.{profile}.json").read_text())
        self.k = PROFILES[profile]["k"]
        self.n_bits = PROFILES[profile]["n"]
        self.N = int(v["public_key"]["n"], 16)
        self.d = int(v["d"], 16)

    def sign(self, h_i: bytes, f: bytes) -> bytes:
        x = fdh(self.k, message_digest(self.n_bits, h_i, f))
        return pow(x, self.d, self.N).to_bytes((self.k + 7) // 8, "big")

    def check(self, h_i: bytes, f: bytes, sigma: bytes) -> bool:
        s = int.from_bytes(sigma, "big")
        return s < self.N and pow(s, 3, self.N) == fdh(self.k, message_digest(self.n_bits, h_i, f))
