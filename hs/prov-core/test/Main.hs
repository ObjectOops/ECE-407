-- | Known-answer and property tests for @prov-core@. Runs natively
-- (@cabal test prov-core-test@) and under wasm (@scripts/test-wasm.sh@).
-- Pass @-p PATTERN@ to run a subset.
module Main (main) where

import Test.Tasty

import qualified Test.Bignum
import qualified Test.Hash
import qualified Test.Sig
import qualified Test.Vectors
import qualified Test.Wire

main :: IO ()
main = do
  vectors <- Test.Vectors.tests
  defaultMain (testGroup "prov-core" [Test.Hash.tests, Test.Bignum.tests, Test.Sig.tests, Test.Wire.tests, vectors])
