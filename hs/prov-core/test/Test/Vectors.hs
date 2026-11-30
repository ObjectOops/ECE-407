-- | The committed files in @testvectors/@ must equal what this build
-- regenerates. Run natively and under wasm, this checks that both targets
-- compute identical primitives (and that nobody changed one silently).
-- Regenerate with @cabal run prov -- testvectors@ after an intended change.
module Test.Vectors (tests) where

import Test.Tasty
import Test.Tasty.HUnit

import Prov.Circuit.Sha256 (Sha256Circuit)
import Prov.TestVectors (testVectors)
import TestUtil (readRepoJSON)

tests :: Sha256Circuit -> IO TestTree
tests sha = do
  vectors <- testVectors sha
  pure $
    testGroup
      "Test vectors"
      [ testCase name $ do
          committed <- readRepoJSON ("testvectors/" <> name)
          assertBool ("testvectors/" <> name <> " differs from the regenerated vector") (committed == regenerated)
      | (name, regenerated) <- vectors
      ]
