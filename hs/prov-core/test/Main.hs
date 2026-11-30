-- | Known-answer and property tests for @prov-core@. Runs natively
-- (@cabal test prov-core-test@) and under wasm (@scripts/test-wasm.sh@).
-- Pass @-p PATTERN@ to run a subset.
module Main (main) where

import Test.Tasty

import qualified Test.Bignum
import qualified Test.Circuit
import qualified Test.Garble
import qualified Test.Hash
import qualified Test.Issuance
import qualified Test.OT
import qualified Test.Sig
import qualified Test.Vectors
import qualified Test.Wire
import TestUtil (loadSha)

main :: IO ()
main = do
  sha <- loadSha
  vectors <- Test.Vectors.tests sha
  defaultMain $
    testGroup
      "prov-core"
      [Test.Hash.tests, Test.Bignum.tests, Test.Sig.tests, Test.Wire.tests, Test.Circuit.tests sha, Test.Garble.tests sha, Test.OT.tests, Test.Issuance.tests sha, vectors]
