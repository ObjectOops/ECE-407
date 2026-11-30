# Test vectors

Known-answer vectors as JSON, shared by every implementation so that the native
build, the wasm build and Python can be checked against each other:

- Haskell test suites (`hs/*/test`), run natively and under wasm, regenerate
  every vector and require it to equal the committed file.
- Python tests (`py/tests/test_vectors_crosscheck.py`) recompute the
  hash-based values independently with `hashlib`, following SPEC.md.
- The web build's smoke test under Node (later).

| File | Contents |
|---|---|
| `hash.json` | `H(t ‖ x)` for every spec §3 tag, HMAC-SHA-256 (including RFC 4231 test case 2), h_I and m for each profile |
| `lamport.dev.json` | Charlie's seed, sample Lamport secrets and public values, all leaves, R_C, and one σ_C |
| `membership.dev.json` | a membership tree with two real witnesses and two dummies, T, and both paths |
| `rsa.dev.json`, `rsa.poc.json` | an RSA key (p, q, d), FDH(m), σ, and one blind/sign/unblind round |
| `image.json`, `image.png` | a small synthetic PNG and its canonical-pixel hash, h_I and pHash f (written by `python -m provimg testvectors`, checked by the Python tests and later the browser smoke test) |
| `circuit.dev.json` | the issuance circuit C_{N,T} for those keys and that tree: input/output sizes, gate counts, the SHA-256 of its Bristol netlist, and its output on the fixture witness, which must be (1, m') with m' from `rsa.dev.json` |

Every file records the profile it was generated with. The vectors come from
fixed ASCII seeds (`Prov.TestVectors`), and they fit together: the message, Charlie's key, the
membership tree, Alice's key and Bob's r form one valid issuance witness. They are **test keys** and must never be
used for anything else.

Regenerate after an intended change to a primitive, an encoding, or the circuit (any change to
the gates the DSL emits changes `netlist_sha256`):

```
cabal run prov -- testvectors                       # everything except the image vector
cd py && .venv/bin/python -m provimg testvectors   # image.json and image.png
```

then update every consumer together (see CLAUDE.md, "Cross-language contract").
