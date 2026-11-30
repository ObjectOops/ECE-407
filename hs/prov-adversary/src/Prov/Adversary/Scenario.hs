-- | A scenario: id, description, the security goal it targets (G1–G5, spec §2.1), the expected outcome (defended, or a known limitation from spec §11) and a runner that reports a step-by-step log.
--
-- Running a scenario plays the attack for real: the honest parties of
-- "Prov.Protocol.Alice" and "Prov.Protocol.Bob" with one step replaced
-- (never copied), on the deterministic @dev@ test fixture of
-- "Prov.TestVectors". The runner returns what actually happened:
--
-- * 'Defended': the protocol stopped the attack (and how);
-- * 'AttackSucceeded': the attacker got what they wanted.
--
-- A scenario /passes/ when the result matches its expectation: 'Defended'
-- for 'ExpectDefended', 'AttackSucceeded' for a 'KnownLimitation' (the
-- demonstration shows the limitation is real).
module Prov.Adversary.Scenario
  ( Party (..)
  , Goal (..)
  , Expected (..)
  , Result (..)
  , Scenario (..)
  , Env (..)
  , Log
  , matches
  , resultSummary
    -- * Helpers for runners
  , World (..)
  , newWorld
  , witnessFor
  , messageFor
  , issue
  , aliceView
  , bobView
  , brief
  , hexStr
  ) where

import Control.Exception (SomeException, displayException)
import qualified Data.ByteString as B
import qualified Data.ByteString.Char8 as BC

import Prov.Circuit.DSL (Circuit)
import Prov.Circuit.Provenance (provenanceCircuit)
import Prov.Circuit.Sha256 (Sha256Circuit)
import Prov.Crypto.Hash (imageHash, messageDigest)
import Prov.Crypto.Random (systemRng)
import Prov.Garble.Garble (Scheme (..))
import Prov.OT (OTMode (..))
import Prov.Profile
import Prov.Protocol.Alice
import Prov.Protocol.Bob
import Prov.Protocol.Issuance
import Prov.Protocol.Messages (noProgress)
import Prov.Sig.Lamport (charlieSign)
import Prov.Sig.Merkle (authPath, treeRoot)
import Prov.Sig.RSA
import Prov.TestVectors (Fixture (..), fixture)
import Prov.Wire (Witness (..))

data Party = Alice | Bob | Victor
  deriving (Eq, Show)

-- | The goal attacked (spec §2.1), or plain correctness.
data Goal = G1 | G2 | G3 | G4 | G5 | Correctness
  deriving (Eq, Show)

data Expected
  = ExpectDefended
  | KnownLimitation String  -- ^ the spec §11 item, e.g. "§11.3"
  deriving (Eq, Show)

data Result
  = Defended String         -- ^ how the protocol stopped the attack
  | AttackSucceeded String  -- ^ what the attacker achieved
  deriving (Eq, Show)

-- | Everything a runner needs that @prov-adversary@ cannot load itself.
newtype Env = Env {envSha :: Sha256Circuit}

type Log = String -> IO ()

data Scenario = Scenario
  { scId          :: String
  , scParty       :: Party
  , scTitle       :: String
  , scDescription :: String
  , scGoal        :: Goal
  , scExpected    :: Expected
  , scRun         :: Env -> Log -> IO Result
  }

matches :: Expected -> Result -> Bool
matches ExpectDefended (Defended _) = True
matches (KnownLimitation _) (AttackSucceeded _) = True
matches _ _ = False

resultSummary :: Result -> String
resultSummary (Defended s) = "defended: " <> s
resultSummary (AttackSucceeded s) = "attack succeeded: " <> s

-- | The @dev@ fixture as a running system: Alice's key, the published
-- circuit for her N and the membership root T, and Charlie's key.
data World = World
  { wFixture :: Fixture
  , wCircuit :: Circuit
  }

newWorld :: Env -> IO World
newWorld env = do
  fx <- fixture dev
  pure (World fx (provenanceCircuit (envSha env) dev (skPublic (fxAlice fx)) (treeRoot (fxMembership fx))))

-- | The digest of a named example image.
messageFor :: String -> B.ByteString
messageFor name = messageDigest (digestBits dev) (imageHash (BC.pack name)) (B.replicate 8 0x5a)

-- | Charlie's honest witness for an example image, signed with the given leaf.
witnessFor :: World -> Int -> String -> Witness
witnessFor w leaf name =
  let fx = wFixture w
      m = messageFor name
   in Witness "dev" (imageHash (BC.pack name)) (B.replicate 8 0x5a) m (charlieSign (fxCharlie fx) leaf m) 0 (authPath (fxMembership fx) 0)

-- | One issuance (half-gates, IKNP) with the given steps.
issue :: World -> AliceSteps -> BobSteps -> Witness -> IO IssuanceOutcome
issue w aSteps bSteps wit = do
  let sk = fxAlice (wFixture w)
      aCfg = AliceConfig sk (wCircuit w) HalfGates Extension systemRng noProgress
      bCfg = BobConfig dev (skPublic sk) (wCircuit w) HalfGates Extension systemRng noProgress
  issueInMemory aCfg aSteps bCfg bSteps wit

-- | One-line descriptions of each party's outcome, for the log.
aliceView, bobView :: IssuanceOutcome -> String
aliceView o = either (\e -> "Alice stopped: " <> short e) (\m' -> "Alice signed m' = " <> show m') (outcomeAlice o)
bobView o = either (\e -> "Bob stopped: " <> short e) (\r -> "Bob obtained sigma = " <> show (bobSignature r)) (outcomeBob o)

short :: SomeException -> String
short = brief

-- | The first line of an exception's message.
brief :: SomeException -> String
brief = takeWhile (/= '\n') . displayException

hexStr :: B.ByteString -> String
hexStr = concatMap (\b -> [digits !! fromIntegral (b `div` 16), digits !! fromIntegral (b `mod` 16)]) . B.unpack
  where
    digits = "0123456789abcdef"
