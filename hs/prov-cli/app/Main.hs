-- | The @prov@ executable: subcommands for each party, TCP transport, file and JSON I/O,
-- and @prov attack@ for the adversary scenarios.
--
-- Implemented so far (M1): @prov testvectors@. The party subcommands
-- arrive in M7.
module Main (main) where

import Data.Aeson.Encode.Pretty (Config (..), defConfig, encodePretty', Indent (Spaces))
import qualified Data.ByteString.Lazy.Char8 as BL
import Options.Applicative
import System.Directory (createDirectoryIfMissing)
import System.FilePath ((</>))

import Prov.TestVectors (testVectors)

data Command
  = TestVectors FilePath

commandParser :: Parser Command
commandParser =
  hsubparser
    ( command
        "testvectors"
        ( info
            (TestVectors <$> strOption (long "out" <> metavar "DIR" <> value "testvectors" <> showDefault <> help "Directory to write the vector files into"))
            (progDesc "Regenerate the known-answer test vectors (deterministic)")
        )
    )

main :: IO ()
main = do
  cmd <- execParser (info (commandParser <**> helper) (fullDesc <> progDesc "Blind provenance signatures (see SPEC.md)"))
  case cmd of
    TestVectors dir -> do
      createDirectoryIfMissing True dir
      vectors <- testVectors
      mapM_
        ( \(name, v) -> do
            BL.writeFile (dir </> name) (encodePretty' defConfig {confIndent = Spaces 2, confCompare = compare} v <> BL.pack "\n")
            putStrLn ("wrote " <> (dir </> name))
        )
        vectors
