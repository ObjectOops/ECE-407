-- | The @prov@ executable: one subcommand per party action, the TCP
-- transport for issuance, file and JSON I/O (implementation notes §2), and
-- developer tools. @prov attack@ for the adversary scenarios arrives in M8.
--
-- A typical local run (see the README walkthrough):
--
-- > prov alice-keygen --profile dev --key alice.key.json --public alice.pub.json
-- > prov charlie-keygen --profile dev --out charlie.json        # prints R_C
-- > prov alice-tree --profile dev --root <R_C> --out tree.json
-- > prov alice-serve --key alice.key.json --tree tree.json --port 4070 --iknp
-- > prov charlie-sign --charlie charlie.json --tree tree.json --h-i <hex> --f <hex> --out witness.json
-- > prov bob-issue --public alice.pub.json --tree tree.json --witness witness.json --port 4070 --iknp --out sig.json
module Main (main) where

import qualified Data.Text as T
import Options.Applicative

import Attacks
import DevTools
import Parties
import Prov.Garble.Garble (Scheme (..))
import Prov.OT (OTMode (..))
import Prov.Profile (Profile, profileByName)
import Prov.Wire (hexDecode)

data Command
  = TestVectors FilePath FilePath
  | Bench FilePath
  | OTGroup
  | AliceKeygen Profile FilePath FilePath
  | CharlieKeygen Profile FilePath
  | AliceTree Profile Int [String] FilePath
  | CharlieSign FilePath FilePath String String FilePath
  | AliceServe FilePath ServeOptions
  | BobIssue FilePath IssueOptions
  | VerifySig FilePath
  | CircuitInfo FilePath FilePath FilePath (Maybe FilePath)
  | AttackList
  | AttackRun FilePath Bool [String]

profileOption :: Parser Profile
profileOption =
  option
    (maybeReader profileByName)
    (long "profile" <> metavar "dev|poc|full" <> value' "dev" <> help "Parameter profile (spec §3.6); dev and poc are toy sizes")
  where
    value' name = maybe mempty value (profileByName name) <> showDefaultWith (const name)

circuitOption :: Parser FilePath
circuitOption = strOption (long "sha256-circuit" <> metavar "FILE" <> value "circuits/sha256.txt" <> showDefault <> help "The vendored Bristol SHA-256 circuit")

settingsOptions :: Parser Settings
settingsOptions =
  Settings
    <$> flag HalfGates PointPermute (long "point-permute" <> help "Garble with 4-row point-and-permute tables instead of half-gates")
    <*> flag BaseOT Extension (long "iknp" <> help "Use IKNP OT extension (with the KOS check) instead of one Chou-Orlandi OT per input bit")

file :: String -> String -> Parser FilePath
file name helpText = strOption (long name <> metavar "FILE" <> help helpText)

commandParser :: Parser Command
commandParser =
  hsubparser
    ( cmd "alice-keygen" "Generate Alice's RSA key (e = 3)" (AliceKeygen <$> profileOption <*> file "key" "Private key file to write" <*> file "public" "Public key file to write")
        <> cmd "charlie-keygen" "Generate a Charlie key tree; prints its root R_C" (CharlieKeygen <$> profileOption <*> file "out" "Charlie's private state file to write")
        <> cmd
          "alice-tree"
          "Build and write the membership tree T for the given Charlie roots"
          ( AliceTree <$> profileOption
              <*> option auto (long "epoch" <> metavar "N" <> value 0 <> showDefault <> help "Epoch number")
              <*> some (strOption (long "root" <> metavar "HEX" <> help "A Charlie root R_C (repeat for each witness)"))
              <*> file "out" "Tree file to write"
          )
        <> cmd
          "charlie-sign"
          "Witness an image: sign m = trunc_n H(06 || h_I || f) with the next one-time key"
          ( CharlieSign <$> file "charlie" "Charlie's state file (its leaf counter is updated)" <*> file "tree" "The membership tree"
              <*> strOption (long "h-i" <> metavar "HEX" <> help "h_I, 32 bytes")
              <*> strOption (long "f" <> metavar "HEX" <> help "the pHash f, 8 bytes")
              <*> file "out" "Witness file to write"
          )
        <> cmd
          "alice-serve"
          "Serve issuance sessions over TCP (prints 'listening on HOST:PORT' when ready)"
          ( AliceServe <$> circuitOption
              <*> ( ServeOptions <$> file "key" "Alice's private key" <*> file "tree" "The membership tree"
                      <*> strOption (long "host" <> value "127.0.0.1" <> showDefault)
                      <*> option auto (long "port" <> value 4070 <> showDefault <> help "0 picks a free port")
                      <*> settingsOptions
                      <*> switch (long "once" <> help "Serve one session, then exit (non-zero if it failed)")
                  )
          )
        <> cmd
          "bob-issue"
          "Obtain Alice's blind signature on a witnessed message, over TCP"
          ( BobIssue <$> circuitOption
              <*> ( IssueOptions <$> file "public" "Alice's public key" <*> file "tree" "The membership tree" <*> file "witness" "Charlie's witness"
                      <*> strOption (long "host" <> value "127.0.0.1" <> showDefault)
                      <*> option auto (long "port" <> value 4070 <> showDefault)
                      <*> settingsOptions
                      <*> file "out" "Signature file to write"
                  )
          )
        <> cmd "verify-sig" "Check signatures given as JSON lines {h_i, f, sigma} on stdin" (VerifySig <$> file "public" "Alice's public key")
        <> cmd
          "circuit"
          "Describe the published circuit C_{N,T}: its netlist hash and size (optionally write the netlist)"
          ( CircuitInfo <$> circuitOption <*> file "public" "Alice's public key" <*> file "tree" "The membership tree"
              <*> optional (file "emit" "Write the Bristol Fashion netlist here")
          )
        <> cmd
          "attack"
          "Adversary scenarios (spec §2.1, §11): list them, or run some and show each step"
          ( hsubparser
              ( cmd "list" "List the scenarios" (pure AttackList)
                  <> cmd
                    "run"
                    "Run scenarios (exit status 1 if any outcome differs from its expectation)"
                    ( AttackRun <$> circuitOption
                        <*> switch (long "all" <> help "Run every scenario")
                        <*> many (argument str (metavar "ID..."))
                    )
              )
          )
        <> cmd
          "testvectors"
          "Regenerate the known-answer test vectors (deterministic)"
          (TestVectors <$> strOption (long "out" <> metavar "DIR" <> value "testvectors" <> showDefault <> help "Directory to write the vector files into") <*> circuitOption)
        <> cmd "ot-group" "Re-derive the Chou-Orlandi Schnorr group from its public seed label" (pure OTGroup)
        <> cmd "bench" "Time the circuit, OT, garbling and issuance phases on the dev test fixture" (Bench <$> circuitOption)
    )
  where
    cmd name desc p = command name (info p (progDesc desc))

main :: IO ()
main = do
  c <- execParser (info (commandParser <**> helper) (fullDesc <> progDesc "Blind provenance signatures (see SPEC.md)"))
  case c of
    TestVectors dir shaPath -> loadSha shaPath >>= testVectorsCmd dir
    Bench shaPath -> loadSha shaPath >>= bench
    OTGroup -> otGroupCmd
    AliceKeygen p key pub -> aliceKeygen p key pub
    CharlieKeygen p out -> charlieKeygen p out
    AliceTree p epoch roots out -> mapM (unhex "--root") roots >>= \rs -> aliceTree p epoch rs out
    CharlieSign ch tree hI f out -> do
      hI' <- unhex "--h-i" hI
      f' <- unhex "--f" f
      charlieSign ch tree hI' f' out
    AliceServe shaPath o -> loadSha shaPath >>= \sha -> aliceServe sha o
    BobIssue shaPath o -> loadSha shaPath >>= \sha -> bobIssue sha o
    VerifySig pub -> verifySig pub
    CircuitInfo shaPath pub tree emit -> loadSha shaPath >>= \sha -> circuitInfo sha pub tree emit
    AttackList -> attackList
    AttackRun shaPath allOf ids -> loadSha shaPath >>= \sha -> attackRun sha allOf ids
  where
    unhex what s = either (\e -> fail (what <> ": " <> e)) pure (hexDecode (T.pack s))
