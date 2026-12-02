# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

A learning proof of concept for blind provenance signatures: an issuer (Alice) blind-signs an image hash for a requester (Bob) only if Bob proves, inside a garbled circuit, that a trusted witness (Charlie) signed it. Anyone (Victor) verifies with Alice's public key. [SPEC.md](SPEC.md) is the source of truth for the protocol, notation, parameter profiles, and security goals (G1 to G5, §2.1). Module header comments cite spec sections; keep those citations accurate when editing.

Haskell does all the cryptography; Python does all the image work. Both run natively (the `prov` CLI) and in the browser (a static web demo built from wasm and Pyodide).

## Commands

Environment setup is done by `.devcontainer/post-create.sh` (idempotent; `INSTALL_PLAYWRIGHT=1` adds headless Chromium). The GHC wasm toolchain revision is pinned in `scripts/install-ghc-wasm.sh`, shared with the Pages workflow.

| Task | Command |
|---|---|
| Build (native) | `cabal build all` |
| Test (native Haskell) | `cabal test all` |
| One Haskell suite | `cabal test prov-core-test` or `cabal test prov-adversary-test` |
| List / select Haskell tests | `cabal run prov-core-test -- --list-tests`, `cabal run prov-core-test -- -p '/Circuits/ && !/Issuance/'` (tasty patterns; see README "Listing and selecting tests"). Slow tests (base-OT issuances) run only with `--slow-tests`; wrap new slow tests in `slowTestCase` from `test/TestUtil.hs` |
| Build (wasm) | `scripts/wasm-cabal build all` |
| Test Haskell under wasmtime | `scripts/test-wasm.sh [args passed to each test binary]` |
| Test (Python) | `cd py && .venv/bin/python -m pytest` |
| One Python test | `cd py && .venv/bin/python -m pytest tests/test_x.py::test_name` |
| Everything | `scripts/test-all.sh` (`SKIP_WASM=1` skips wasm) |
| Build the web demo | `scripts/build-web.sh` (output in `web/dist/`; copies `web/test_data.zip`, served at `/test_data.zip`, if present) |
| Deploy the web demo | `.github/workflows/pages.yml`, started by hand; requires `web/test_data.zip` |
| Build and serve the demo | `scripts/serve-web.sh`, then <http://localhost:8000/> |
| Run the CLI | `cabal run prov -- <subcommand>` (parties: `alice-keygen`, `charlie-keygen`, `alice-tree`, `charlie-sign`, `alice-serve`, `bob-issue`, `verify-sig`, `circuit`; see the README walkthrough) |
| Regenerate test vectors | `cabal run prov -- testvectors` (from `Prov.TestVectors`; the Haskell tests require the committed files to match) |
| Adversary scenarios | `cabal run prov -- attack list` / `attack run ID... \| --all` (protocol level, about 2.5 min for all) and `cd py && .venv/bin/python -m provimg attack list` / `attack run --all` (image level) |
| Benchmark circuit and garbling phases | `cabal run prov -- bench` (dev fixture; `+RTS -s` for memory) |
| Python package | `cd py && .venv/bin/python -m provimg` |

`scripts/wasm-cabal` wraps the GHC wasm toolchain's cabal (from `~/.ghc-wasm`) with `--project-file=cabal.project.wasm --builddir=dist-wasm`. Native builds use `cabal.project` (GHC 9.10.3) and `dist-newstyle/`. Both pin the same Hackage `index-state`.

## Architecture

### Two build targets, one core

- `cabal.project` (native): `prov-core`, `prov-adversary`, and `prov-cli`.
- `cabal.project.wasm` (wasm32-wasi): `prov-core`, `prov-adversary`, and `prov-web`. `prov-cli` is excluded because `network` does not build for wasm; `prov-web` is `buildable: False` natively.

Consequences:

- `prov-core` and `prov-adversary` must do no network or file I/O and may only depend on packages that build for wasm32-wasi. This is why hashing uses `cryptohash-sha256`, bignum arithmetic uses `ghc-bignum` primitives directly (`Prov.Crypto.Bignum`), and randomness uses a C FFI call to `getentropy` (glibc natively, WASI `random_get` under wasm). Check wasm compatibility before adding any dependency to these two packages, and run `scripts/test-wasm.sh` after changes to them.
- Test suites run both natively and under wasmtime, with the repository mounted at `/`, so tests read `testvectors/` and `circuits/` by repo-relative paths.

### Haskell packages

- `hs/prov-core`: everything cryptographic. Layers, bottom up: `Prov.Crypto.*` (hash with domain-separation tags, randomness, bignum), `Prov.Circuit.*` (DSL, Bristol parser, SHA-256 built on the vendored compression circuit, plaintext evaluator as the reference, netlist emission and hashing, and the issuance circuit C_{N,T} in `Provenance`), `Prov.Garble.*` (free-XOR with point-and-permute 4-row tables or half-gates, deterministic from a seed so the JKO check can regenerate it; tables are streamed in chunks with a running hash by `Prov.Garble.Stream`), `Prov.OT.*` (Chou-Orlandi base OT over a Schnorr group derived from a public seed label in `Prov.OT.Group`, and IKNP extension with the KOS15 consistency check in GF(2^128); `Prov.OT` selects between them, and IKNP is required for the web build), `Prov.Sig.*` (Lamport, Merkle, RSA with e = 3, FDH, Chaum blinding), and `Prov.Protocol.*` (parties written against the abstract `Channel`, with an in-memory implementation and `runParties`, which runs two parties as green threads and cancels one if the other fails). `Prov.Profile` defines the `dev`, `poc`, and `full` parameter profiles (spec §3.6). `Prov.Wire` holds the JSON encodings of cross-language values. `Prov.TestVectors` generates `testvectors/` deterministically from fixed seeds.
- Circuits are programs, not in-memory netlists: a circuit is written once against the `Backend` record in `Prov.Circuit.DSL` (with constant folding of public values) and run by each backend (plaintext, gate counter and netlist hasher, and later the garbler and evaluator). Gates stream through; never materialise a whole netlist or per-wire state for C_{N,T}, because of the 2 GiB wasm heap. `circuits/sha256.txt` is passed to `prov-core` as bytes (`loadSha256Circuit` checks its hash); callers read the file.
- `Prov.Protocol.Alice` and `Prov.Protocol.Bob` are assembled from exported individual steps (`AliceSteps`, `BobSteps`, with `honestAlice` and `honestBob`) so that `prov-adversary` can substitute single steps. Preserve that decomposition. `Prov.Protocol.Issuance.issueInMemory` runs both parties in one process. Alice's OT randomness is derived from her garbling seed, so Bob's JKO check (`Prov.Protocol.JKO`) can replay her side of the OT from the recorded transcript; keep every random choice Alice makes before the seed reveal seed-derived.
- `hs/prov-adversary`: attack scenarios. Each `Scenario` has an id, the goal it targets, an expected outcome (defended, or a known limitation from spec §11), and a runner that produces a step-by-step log. `Prov.Adversary.Registry` is the single list consumed by `prov attack`, the web demo, and the adversary test suite (which checks each outcome matches its expectation). New scenarios must be added to the registry. Runners use the deterministic `dev` fixture (`World`, `witnessFor`, `issue` in `Prov.Adversary.Scenario`); a cheating Bob also skips his own JKO check. Image-level scenarios (Victor) live in `py/provimg/attacks.py` with their own list.
- `hs/prov-cli`: the `prov` executable: `Parties` (the subcommands), `Tcp` (length-prefixed frames and the settings handshake before issuance), `Files` (JSON files written atomically; the private formats `AlicePrivate` and `CharlieFile` live in `Prov.Wire` because the web demo accepts them as pasted keys; Charlie's leaf counter is saved before his signature is released), and `DevTools` (test vectors, the OT group, `bench`).
- `hs/prov-web`: a WASI reactor (`-no-hs-main`, `main` is never called) exposing functions via JSFFI: key generation or pasted keys, Charlie's witness, issuance with an event callback (phases, every protocol message through a tap on the in-memory channel, table progress), signature checks, and the adversary scenarios. Session state (keys, the published circuit and its gate counts) lives in global `IORef`s. JSON crosses as strings. `provCheck` is a `sync` export because Python calls it inside its verification loop; the others are async and answer `{"error": …}` instead of throwing. Every `foreign export javascript` name must also be added to the `--export` linker flag in `prov-web.cabal`.

### Python (`py/provimg`)

Canonical pixels and the exact hash h_I (`canon`, images are (H, W, 3) uint8 RGB arrays), 64-bit pHash fingerprint and τ (`phash`), sidecar and watermark payloads (`payload`), watermark backends behind one interface (`watermark/`; `blind_watermark` is the default, with a vectorised extraction checked against the library's; `invisible-watermark` is optional), geometry search (`geometry`), EXACT/PERCEPTUAL/NONE verification with the signature check injected as a callback so the cryptography stays in Haskell (`verify`), deterministic synthetic images (`synthetic`), τ calibration (`calibrate`), image-level attack scenarios (`attacks`; `python -m provimg attack`, which signs a test image via `cli.local_world`), and the web demo's entry points (`web`: bytes in, PNG bytes and hex out, with images returned as `(rgb, info)` tuples so the worker can keep them as proxies). Python tests that need a signature use the test-only reference RSA-FDH in `py/tests/reference.py` with the committed test key; photo-based tests skip when `py/tests/data/photos/` (git-ignored, filled by `scripts/fetch-photos.sh`) is empty. Only `cli.py` and `__main__.py` may touch files or processes, because the web demo imports the other modules unchanged under Pyodide. The native CLI (`sign`, `verify`, `transplant`) drives the Haskell `prov` executable via subprocess and JSON (found via `PROV_BIN` or `cabal list-bin prov`); `py/tests/test_cli_e2e.py` runs it end to end over TCP and skips if `prov` is not built. Dependencies are pinned in `requirements*.txt`; `ImageHash` and `blind-watermark` are pure Python because the web demo installs them with micropip.

### Cross-language contract

Values crossing Haskell, Python, and JavaScript (h_I, f, m, σ_C, σ, and the sidecar) are hex-encoded JSON described in `schemas/`. `testvectors/` holds known-answer JSON vectors (one file per component, recording its profile) that the native Haskell build, the wasm build, Python, and the web smoke test must all agree on. When changing an encoding or primitive, update the schema, the vectors, and every consumer together.

### Web demo (`web/`)

Three hand-written pages share `style.css` (an early-web look) and `katex-init.js` (KaTeX auto-render for `$…$`; KaTeX is bundled from npm): `index.html` (home), `reference.html` (a simplified protocol description; diagrams are HTML tables), and `demo.html`. The user supplies the page text; keep wording changes to what they approve.

`scripts/build-web.sh` builds `prov-web.wasm`, generates `ghc_wasm_jsffi.js` with GHC's `post-link.mjs`, and copies the pages, `py/provimg` (also as `provimg.zip` for Pyodide), `circuits/sha256.txt`, `@bjorn3/browser_wasi_shim`, and KaTeX into `web/dist/`. `worker.js` is a single module worker hosting both the Haskell module and Pyodide (loaded from the jsDelivr CDN at runtime, not bundled), because Python's verification calls `provCheck` synchronously; it runs each demo flow and turns protocol events into log rows (the step descriptions live there). `app.js` runs the page and only exchanges messages with the worker. A JavaScript exception inside a callback called from Haskell stalls the Haskell scheduler, so callbacks catch their own errors.

## Writing style

In prose (docs, comments, and commit messages), avoid long dashes; use commas, colons, semicolons, parentheses, or separate sentences instead. The one exception is an en dash for a range (for example "G1–G5" or "10–20%"). Join names with a plain hyphen (for example "Chou-Orlandi"). Use the Oxford comma in lists.

In Markdown, write inline math as `` $`…`$ `` rather than `$…$`: GitHub applies Markdown before LaTeX, so `_` and `*` inside plain dollar math turn into emphasis. In table rows, write `\Vert` instead of `\|`, because GFM turns `\|` into `|` even inside code spans.
