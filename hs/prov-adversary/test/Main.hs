-- | Runs every scenario in the registry and checks its outcome matches the
-- expected one (defended, or a demonstrated known limitation). The
-- scenarios run full @dev@ issuances, so this suite takes a few minutes
-- natively. Select some with @-p@, e.g. @-p alice-linking@.
module Main (main) where

import qualified Data.ByteString as B
import System.Directory (doesFileExist, getCurrentDirectory)
import System.FilePath (takeDirectory, (</>))
import Test.Tasty
import Test.Tasty.HUnit

import Prov.Adversary.Registry
import Prov.Adversary.Scenario
import Prov.Circuit.Sha256 (loadSha256Circuit)

-- | The repository root (natively the package directory's ancestor; under
-- wasmtime, @/@).
findRepoRoot :: IO FilePath
findRepoRoot = getCurrentDirectory >>= go
  where
    go dir = do
      found <- doesFileExist (dir </> "SPEC.md")
      if found then pure dir else let up = takeDirectory dir in if up == dir then fail "SPEC.md not found" else go up

main :: IO ()
main = do
  root <- findRepoRoot
  sha <- B.readFile (root </> "circuits" </> "sha256.txt") >>= either fail pure . loadSha256Circuit
  let env = Env sha
  defaultMain $
    testGroup
      "prov-adversary"
      [ testCase (scId sc) $ do
          (r, ok) <- runScenario env (\_ -> pure ()) sc
          assertBool ("expected " <> show (scExpected sc) <> ", got: " <> resultSummary r) ok
      | sc <- scenarios
      ]
