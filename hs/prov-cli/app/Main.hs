-- | The @prov@ executable: subcommands for each party, TCP transport, file and JSON I/O,
-- and @prov attack@ for the adversary scenarios.
--
-- Implemented so far (M1): @prov testvectors@. The party subcommands
-- arrive in M7.
module Main (main) where

import Data.Aeson.Encode.Pretty (Config (..), defConfig, encodePretty', Indent (Spaces))
import qualified Data.ByteString as B
import qualified Data.ByteString.Lazy.Char8 as BL
import Options.Applicative
import System.Directory (createDirectoryIfMissing)
import System.FilePath ((</>))

import Prov.Circuit.Sha256 (Sha256Circuit, loadSha256Circuit)
import Prov.TestVectors (testVectors)

data Command
  = TestVectors FilePath FilePath

commandParser :: Parser Command
commandParser =
  hsubparser
    ( command
        "testvectors"
        ( info
            ( TestVectors
                <$> strOption (long "out" <> metavar "DIR" <> value "testvectors" <> showDefault <> help "Directory to write the vector files into")
                <*> circuitOption
            )
            (progDesc "Regenerate the known-answer test vectors (deterministic)")
        )
    )

circuitOption :: Parser FilePath
circuitOption = strOption (long "sha256-circuit" <> metavar "FILE" <> value "circuits/sha256.txt" <> showDefault <> help "The vendored Bristol SHA-256 circuit")

loadSha :: FilePath -> IO Sha256Circuit
loadSha path = B.readFile path >>= either (fail . ((path <> ": ") <>)) pure . loadSha256Circuit

main :: IO ()
main = do
  cmd <- execParser (info (commandParser <**> helper) (fullDesc <> progDesc "Blind provenance signatures (see SPEC.md)"))
  case cmd of
    TestVectors dir shaPath -> do
      sha <- loadSha shaPath
      createDirectoryIfMissing True dir
      vectors <- testVectors sha
      mapM_
        ( \(name, v) -> do
            BL.writeFile (dir </> name) (encodePretty' defConfig {confIndent = Spaces 2, confCompare = compare} v <> BL.pack "\n")
            putStrLn ("wrote " <> (dir </> name))
        )
        vectors
