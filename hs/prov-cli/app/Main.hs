-- | The @prov@ executable: subcommands for each party, TCP transport, file and JSON I/O,
-- and @prov attack@ for the adversary scenarios.
--
-- Implemented so far (M1): @prov testvectors@. The party subcommands
-- arrive in M7.
module Main (main) where

import Data.Aeson.Encode.Pretty (Config (..), defConfig, encodePretty', Indent (Spaces))
import qualified Data.ByteString as B
import qualified Data.ByteString.Char8 as BC
import qualified Data.ByteString.Lazy.Char8 as BL
import Options.Applicative
import System.Directory (createDirectoryIfMissing)
import System.FilePath ((</>))

import Control.Monad (forM_)
import Data.IORef
import GHC.Clock (getMonotonicTime)
import Text.Printf (printf)

import Prov.Circuit.Eval (evalCircuit)
import Prov.Circuit.Netlist (countGates, gcAnd, gcInv, gcXor, netlistHash)
import Prov.Circuit.Provenance (bobInputBits, decodeOutput, provenanceCircuit)
import Prov.Circuit.Sha256 (Sha256Circuit, loadSha256Circuit)
import Prov.Garble.Evaluate (Evaluation (..), evaluate)
import Prov.Garble.Garble (Garbling (..), Scheme (..), decodeOutputs, garble)
import Prov.Garble.Labels (xorL)
import Prov.Crypto.Random (systemRng)
import Prov.OT (OTMode (..), otReceive, otSend)
import Prov.OT.Group (Group (..), generateGroup, groupSeedLabel, otGroup)
import Prov.Crypto.Hash (imageHash)
import Prov.Protocol.Alice (AliceConfig (..), honestAlice)
import Prov.Protocol.Bob (BobConfig (..), BobResult (..), honestBob)
import Prov.Protocol.Channel (runParties)
import Prov.Protocol.Issuance (IssuanceOutcome (..), issueInMemory)
import Prov.Protocol.Messages (noProgress)
import Prov.Sig.FDH (verifyDigest)
import Prov.Wire (Witness (..))
import Prov.Profile (dev)
import Prov.Sig.Merkle (authPath, treeRoot)
import Prov.Sig.RSA (PrivateKey (..))
import Prov.TestVectors (Fixture (..), fixture, testVectors)

data Command
  = TestVectors FilePath FilePath
  | Bench FilePath
  | OTGroup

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
        <> command
          "ot-group"
          ( info
              (pure OTGroup)
              (progDesc "Re-derive the Chou-Orlandi Schnorr group from its public seed label")
          )
        <> command
          "bench"
          ( info
              (Bench <$> circuitOption)
              (progDesc "Time the circuit phases on the dev test fixture (run with +RTS -s for memory)")
          )
    )

circuitOption :: Parser FilePath
circuitOption = strOption (long "sha256-circuit" <> metavar "FILE" <> value "circuits/sha256.txt" <> showDefault <> help "The vendored Bristol SHA-256 circuit")

loadSha :: FilePath -> IO Sha256Circuit
loadSha path = B.readFile path >>= either (fail . ((path <> ": ") <>)) pure . loadSha256Circuit

-- | Time a phase and print how long it took.
timed :: String -> IO a -> IO a
timed name act = do
  t0 <- getMonotonicTime
  x <- act
  t1 <- getMonotonicTime
  printf "%-40s %7.2f s\n" name (t1 - t0)
  pure x

bench :: Sha256Circuit -> IO ()
bench sha = do
  fx <- fixture dev
  let pk = skPublic (fxAlice fx)
      c = provenanceCircuit sha dev pk (treeRoot (fxMembership fx))
      bits = bobInputBits dev (fxMessage fx) (fxCharlieSig fx) 0 (authPath (fxMembership fx) 0) (fxR fx)
  counts <- timed "count gates" (countGates c)
  printf "  AND %d, XOR %d, INV %d\n" (gcAnd counts) (gcXor counts) (gcInv counts)
  _ <- timed "plaintext evaluation" (evalCircuit c bits >>= \o -> length o `seq` pure ())
  _ <- timed "netlist hash" (netlistHash c)
  let w = Witness "dev" (imageHash (BC.pack "example")) (B.replicate 8 0x5a) (fxMessage fx) (fxCharlieSig fx) 0 (authPath (fxMembership fx) 0)
  forM_ [(HalfGates, Extension), (HalfGates, BaseOT)] $ \(scheme, mode) -> do
    let aCfg = AliceConfig (fxAlice fx) c scheme mode systemRng noProgress
        bCfg = BobConfig dev pk c scheme mode systemRng noProgress
    IssuanceOutcome ra rb <- timed ("issuance, " <> show scheme <> ", " <> show mode) (issueInMemory aCfg honestAlice bCfg honestBob w)
    either (fail . show) (const (pure ())) ra
    either (fail . show) (\res -> printf "  sigma verifies: %s\n" (show (verifyDigest pk (fxMessage fx) (bobSignature res)))) rb
  let nOT = length bits
      pairs = [(B.replicate 16 0, B.replicate 16 1) | _ <- bits]
  forM_ [Extension, BaseOT] $ \mode -> do
    (ra, rb) <- timed (show mode <> ": " <> show nOT <> " OTs") (runParties (\ch -> otSend mode systemRng ch pairs) (\ch -> otReceive mode systemRng ch bits))
    either (fail . show) pure ra
    either (fail . show) (\got -> printf "  receiver got the chosen messages: %s\n" (show (got == [if b then B.replicate 16 1 else B.replicate 16 0 | b <- bits]))) rb
  forM_ [HalfGates, PointPermute] $ \scheme -> do
    _ <- timed (show scheme <> ": garble (tables discarded)") (garble scheme (B.replicate 32 1) c (\_ -> pure ()))
    ref <- newIORef []
    g <- timed (show scheme <> ": garble (tables kept)") (garble scheme (B.replicate 32 1) c (\ch -> modifyIORef' ref (ch :)))
    chunks <- reverse <$> readIORef ref
    printf "  tables: %d MB\n" (sum (map B.length chunks) `div` 1000000)
    src <- newIORef chunks
    let source = atomicModifyIORef' src (\cs -> case cs of (x : xs) -> (xs, x); [] -> ([], B.empty))
        ins = zipWith (\w0 b -> if b then xorL w0 (gDelta g) else w0) (gInputs g) bits
    e <- timed (show scheme <> ": evaluate") (evaluate scheme c ins source)
    print (decodeOutput <$> decodeOutputs (gDelta g) (gOutputs g) (eOutputs e))

main :: IO ()
main = do
  cmd <- execParser (info (commandParser <**> helper) (fullDesc <> progDesc "Blind provenance signatures (see SPEC.md)"))
  case cmd of
    Bench shaPath -> loadSha shaPath >>= bench
    OTGroup -> do
      gr <- generateGroup groupSeedLabel 2048 256
      printf "p = 0x%x\nq = 0x%x\ng = 0x%x\nmatches otGroup: %s\n" (grP gr) (grQ gr) (grG gr) (show (gr == otGroup))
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
