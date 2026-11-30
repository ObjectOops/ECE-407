-- | Helpers shared by the test modules.
module TestUtil
  ( findRepoRoot
  , readRepoJSON
  , hex
  , loadSha
  ) where

import Data.Aeson (Value, eitherDecodeStrict)
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import qualified Data.Text as T
import System.Directory (doesFileExist, getCurrentDirectory)
import System.FilePath (takeDirectory, (</>))

import Prov.Circuit.Sha256 (Sha256Circuit, loadSha256Circuit)
import Prov.Wire (hexDecode)

-- | The repository root: the nearest directory, from the current one upward,
-- that contains @SPEC.md@. Natively, @cabal test@ runs in the package
-- directory; under wasmtime the repository is mounted at @/@.
findRepoRoot :: IO FilePath
findRepoRoot = getCurrentDirectory >>= go
  where
    go dir = do
      found <- doesFileExist (dir </> "SPEC.md")
      if found
        then pure dir
        else
          let up = takeDirectory dir
           in if up == dir then fail "findRepoRoot: SPEC.md not found above the current directory" else go up

-- | Read a JSON file given by a repo-relative path.
readRepoJSON :: FilePath -> IO Value
readRepoJSON rel = do
  root <- findRepoRoot
  bytes <- B.readFile (root </> rel)
  either (fail . ((rel <> ": ") <>)) pure (eitherDecodeStrict bytes)

-- | Decode a hex literal (for known-answer constants in tests).
hex :: String -> ByteString
hex s = either error id (hexDecode (T.pack s))

-- | The vendored SHA-256 circuit, @circuits/sha256.txt@ (hash-checked).
loadSha :: IO Sha256Circuit
loadSha = do
  root <- findRepoRoot
  src <- B.readFile (root </> "circuits" </> "sha256.txt")
  either fail pure (loadSha256Circuit src)
