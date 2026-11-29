-- | Cryptographic randomness via the C FFI to @getentropy@ (glibc natively, WASI @random_get@ on wasm), plus a seeded deterministic generator for garbling.
module Prov.Crypto.Random () where
