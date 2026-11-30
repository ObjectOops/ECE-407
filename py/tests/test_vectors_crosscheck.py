"""Independent re-derivation of the Haskell test vectors (testvectors/*.json).

The Haskell build generates the vectors; this file recomputes every hash-based
value with Python's hashlib/hmac, following SPEC.md directly, so a vector is
checked by a second implementation rather than only by the code that wrote it.
This is test-only code: the protocol's cryptography lives in Haskell.
"""

import hashlib
import hmac
import json
import math
from pathlib import Path

import pytest

VECTORS = Path(__file__).resolve().parents[2] / "testvectors"

# Spec §3.6
PROFILES = {
    "dev": {"k": 128, "n": 32, "h_c": 4, "h_t": 2},
    "poc": {"k": 512, "n": 128, "h_c": 16, "h_t": 10},
    "full": {"k": 2048, "n": 256, "h_c": 20, "h_t": 16},
}


def load(name):
    return json.loads((VECTORS / name).read_text())


def h(tag, *parts):
    """H(t || x1 || x2 ...), spec §3."""
    return hashlib.sha256(bytes([tag]) + b"".join(parts)).digest()


def trunc(bits, data):
    """First `bits` bits, most significant first (bits is a multiple of 8 here)."""
    assert bits % 8 == 0
    return data[: bits // 8]


def message_digest(n, h_i, f):
    return trunc(n, h(0x06, h_i, f))


def message_bits(n, m):
    return [(m[k // 8] >> (7 - k % 8)) & 1 for k in range(n)]


def lamport_sk(seed, i, j, b):
    data = bytes([0x00]) + i.to_bytes(4, "big") + j.to_bytes(2, "big") + bytes([b])
    return hmac.new(seed, data, hashlib.sha256).digest()[:16]


def lamport_pk(sk):
    return h(0x01, sk)[:16]


def node(left, right):
    return h(0x03, left, right)[:16]


def root_from_path(leaf, index, path):
    cur = leaf
    for level, sib in enumerate(path):
        cur = node(sib, cur) if (index >> level) & 1 else node(cur, sib)
    return cur


def merkle_root(leaves):
    level = leaves
    while len(level) > 1:
        level = [node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def fdh(k, m):
    blocks = (k - 1 + 255) // 256
    stream = b"".join(h(0x05, m, bytes([c])) for c in range(blocks))
    return int.from_bytes(stream, "big") >> (8 * len(stream) - (k - 1))


def x(hexstr):
    return bytes.fromhex(hexstr)


def i(hexstr):
    return int(hexstr, 16)


# --- hash.json ---------------------------------------------------------------


def test_tagged_hashes():
    for case in load("hash.json")["tagged"]:
        assert h(case["tag"], x(case["input"])).hex() == case["output"]


def test_hmac():
    for case in load("hash.json")["hmac"]:
        out = hmac.new(x(case["key"]), x(case["message"]), hashlib.sha256).hexdigest()
        assert out == case["output"]


def test_image_hash_and_message_digest():
    v = load("hash.json")
    for case in v["image_hash"]:
        assert h(0x07, x(case["canonical_pixels"])).hex() == case["h_i"]
    for case in v["message_digest"]:
        assert case["n"] == PROFILES[case["profile"]]["n"]
        assert message_digest(case["n"], x(case["h_i"]), x(case["f"])).hex() == case["m"]


# --- lamport.dev.json --------------------------------------------------------


def test_lamport_keys_tree_and_signature():
    v = load("lamport.dev.json")
    p = PROFILES[v["profile"]]
    seed = x(v["seed"])

    for s in v["secrets"]:
        sk = lamport_sk(seed, s["leaf"], s["j"], s["b"])
        assert sk.hex() == s["sk"]
        assert lamport_pk(sk).hex() == s["pk"]

    leaves = []
    for leaf in range(2 ** p["h_c"]):
        pks = [lamport_pk(lamport_sk(seed, leaf, j, b)) for j in range(1, p["n"] + 1) for b in (0, 1)]
        leaves.append(h(0x02, *pks)[:16])
    assert [lf.hex() for lf in leaves] == v["leaves"]
    assert merkle_root(leaves).hex() == v["root"]

    # Verify sigma_C exactly as spec §3.1 describes: rebuild pk, leaf, root.
    sig = v["signature"]["sigma_c"]
    m = x(v["signature"]["m"])
    pairs = []
    for bit, s_j, q_j in zip(message_bits(p["n"], m), sig["revealed"], sig["others"]):
        a = lamport_pk(x(s_j))
        pairs += [x(q_j), a] if bit else [a, x(q_j)]
    leaf = h(0x02, *pairs)[:16]
    assert root_from_path(leaf, sig["leaf"], [x(s) for s in sig["path"]]).hex() == v["root"]


# --- membership.dev.json -----------------------------------------------------


def test_membership_tree():
    v = load("membership.dev.json")
    tree = v["tree"]
    leaves = [x(lf) for lf in tree["leaves"]]
    assert len(leaves) == 2 ** PROFILES[v["profile"]]["h_t"] == 2 ** tree["height"]
    assert merkle_root(leaves).hex() == tree["root"]
    for c, root_c in enumerate(v["charlie_roots"]):
        member_leaf = h(0x04, x(root_c))[:16]
        assert leaves[c] == member_leaf
        path = next(p["path"] for p in v["paths"] if p["index"] == c)
        assert root_from_path(member_leaf, c, [x(s) for s in path]).hex() == tree["root"]


# --- rsa.*.json --------------------------------------------------------------


@pytest.mark.parametrize("name", ["rsa.dev.json", "rsa.poc.json"])
def test_rsa_fdh_blinding(name):
    v = load(name)
    k = PROFILES[v["profile"]]["k"]
    pk = v["public_key"]
    n, e = i(pk["n"]), pk["e"]
    p, q, d = i(v["p"]), i(v["q"]), i(v["d"])

    assert pk["k"] == k and n.bit_length() == k and e == 3
    assert p * q == n and p % 3 == 2 and q % 3 == 2
    lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
    assert (e * d) % lam == 1

    m = x(v["m"])
    assert fdh(k, m) == i(v["fdh"])
    sigma = i(v["sigma"])
    assert pow(sigma, 3, n) == fdh(k, m)  # Victor's check, spec §9

    b = v["blinding"]
    r = i(b["r"])
    assert i(b["blinded"]) == fdh(k, m) * pow(r, 3, n) % n
    assert i(b["blind_signature"]) == pow(i(b["blinded"]), d, n)
    assert i(b["unblinded"]) == i(b["blind_signature"]) * pow(r, -1, n) % n == sigma


# --- circuit.dev.json --------------------------------------------------------


def test_circuit_vector_is_consistent_with_the_other_vectors():
    """C_{N,T} on the fixture witness must output (1, m') with m' from rsa.dev.json."""
    c = load("circuit.dev.json")
    rsa = load("rsa.dev.json")
    member = load("membership.dev.json")
    p = PROFILES[c["profile"]]

    assert c["n"] == rsa["public_key"]["n"]
    assert c["t"] == member["tree"]["root"]
    # Bob's input layout (Prov.Circuit.Provenance): m, s, q, i_C, pi_C, i_T, pi_T, r
    n, lam = p["n"], 128
    assert c["inputs"] == n + 2 * n * lam + p["h_c"] * (1 + lam) + p["h_t"] * (1 + lam) + p["k"]
    assert c["outputs"] == p["k"] + 1
    assert c["evaluation"]["v"] is True
    assert c["evaluation"]["y"] == rsa["blinding"]["blinded"]
    # Spec §13.1 estimates about 1.6M AND gates for dev; constant folding saves some.
    assert 1_000_000 < c["gates"]["and"] < 1_700_000
