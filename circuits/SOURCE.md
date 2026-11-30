# Vendored circuits

## `sha256.txt`: SHA-256 compression function (Bristol Fashion)

| | |
|---|---|
| Source | https://nigelsmart.github.io/MPC-Circuits/sha256.txt |
| Index page | https://nigelsmart.github.io/MPC-Circuits/ ("'Bristol Fashion' MPC Circuits") |
| Authors (per the index page) | David Archer, Victor Arribas Abril, Steve Lu, Pieter Maene, Nele Mertens, Danilo Sijacic, Nigel Smart |
| Credits (per the index page) | Gate counts for SHA-256 obtained with advice from Steven Goldfeder, from his work in *Zero-Knowledge Contingent Payments Revisited: Attacks and Payments for Services* (Campanelli, Gennaro, Goldfeder, Nizzardo) |
| Origin | Produced from the VHDL in SCALE-MAMBA 1.7 with Synopsys tools, then post-processed into Bristol Fashion |
| Licence | **None stated** on the source page |
| Downloaded | 2026-11-29 (server `Last-Modified: Sat, 21 Nov 2026 12:00:21 GMT`) |
| SHA-256 of file | `bd0a91bb7e97bb60c1468fe8caecc546af3f832bd4152d9c8c4e7527412dd11d` |
| Size | 3 557 037 bytes, 135 079 lines |

Verify with `sha256sum circuits/sha256.txt`.

### Contents

- Header: `135073 135841` (gates, wires); inputs `2 512 256`; outputs `1 256`.
- Gates: 22 573 AND, 110 644 XOR, 1 856 INV (basic format, no `MAND`).
- Per the index page, it "maps an input buffer and an input chaining state to the next chaining state". It is the compression function only: no padding, no IV.
- The bit order of the inputs and outputs is not documented. It is determined empirically against a reference SHA-256 and the convention is documented in `hs/prov-core/src/Prov/Circuit/Sha256.hs` (every bit string is reversed going in and coming out).

The file is used unmodified.
