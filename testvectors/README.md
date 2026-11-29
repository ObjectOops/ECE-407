# Test vectors

Known-answer vectors as JSON, shared by every implementation so that the native
build, the wasm build and Python can be checked against each other:

- Haskell test suites (`hs/*/test`), run natively and under wasm
- Python tests (`py/tests`)
- the web build's smoke test under Node

Each file covers one component (for example SHA-256 compression via the Bristol
circuit, Lamport, Merkle paths, FDH, blinding, OT, garbling, h_I and pHash) and
records the profile it was generated with.
