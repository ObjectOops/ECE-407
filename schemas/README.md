# JSON schemas

Schemas (JSON Schema 2020-12) for the values that cross the Haskell ↔ Python ↔
JavaScript boundary. The `prov` CLI, `provimg` and the web demo all read and
write these formats (implementation notes §3). The Haskell encodings live in
`Prov.Wire`.

| File | Value |
|---|---|
| `common.schema.json` | shared definitions: hex strings of fixed sizes, profile names |
| `public-key.schema.json` | Alice's RSA public key (N, e = 3, k) |
| `charlie-signature.schema.json` | σ_C: leaf index, revealed secrets, other halves, Merkle path |
| `witness.schema.json` | Charlie's bundle to Bob: (h_I, f, m, σ_C, i_T, π_T) |
| `membership-tree.schema.json` | Alice's published tree T for one epoch |
| `sidecar.schema.json` | the sidecar S = {ver, f, σ} |
| `alice-public.schema.json` | Alice's published key file: the profile and her public key |
| `issued-signature.schema.json` | the result of `prov bob-issue`: m and σ |

`prov verify-sig --public FILE` reads one JSON object per line on stdin,
`{"h_i": hex, "f": hex, "sigma": hex}`, and answers each with one line,
`{"valid": true}` or `{"valid": false}` (or `{"error": "..."}` for a
malformed line). Python keeps one such process open during the geometry search.

Conventions:

- Byte strings are lowercase hex.
- Integers modulo N (σ, blinded values) are big-endian, exactly ⌈k/8⌉ bytes.
- Merkle paths list siblings bottom first. Bit t of the leaf index (least
  significant bit first) set means the current node is the right child.
- Keys are snake_case.
