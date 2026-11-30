-- | Malicious-Bob scenarios against issuance soundness (G1): no witness signature, a signature on a different message, a witness outside T, forged output labels, opening a different commitment, and inconsistent IKNP columns.
--
-- A malicious Bob also skips his own JKO check (it only protects him) and
-- opens whatever he likes. Every scenario succeeds only if Alice signs.
module Prov.Adversary.Bob
  ( bobScenarios
  ) where

import Data.Bits (complementBit, xor)
import qualified Data.ByteString as B
import qualified Data.ByteString.Char8 as BC

import Prov.Adversary.Scenario
import Prov.Circuit.DSL (Bit (..))
import Prov.Crypto.Hash (sha256)
import Prov.Garble.Labels (Label (..), xorL)
import Prov.OT.Group (otGroup)
import Prov.OT.IKNP (iknpReceiveTampered)
import Prov.Profile (dev)
import Prov.Protocol.Bob
import Prov.Protocol.Issuance
import Prov.Sig.Lamport
import Prov.Wire (Witness (..))
import Prov.Protocol.Alice (honestAlice)

bobScenarios :: [Scenario]
bobScenarios = [noWitness, otherMessage, foreignKey, forgedLabels, differentOpening, inconsistentIKNP]

-- | Bob as a cheater: no self-protection check.
cheatingBob :: BobSteps
cheatingBob = honestBob {bobCheck = \_ -> pure (Right ())}

-- | Defended if Alice refused to sign.
aliceRefused :: Log -> IssuanceOutcome -> IO Result
aliceRefused say o = do
  say (aliceView o)
  say (bobView o)
  pure $ case outcomeAlice o of
    Left e -> Defended ("Alice refused: " <> brief e)
    Right _ -> AttackSucceeded "Alice signed a message no trusted Charlie witnessed"

junk :: String -> Int -> [B.ByteString]
junk label n = [B.take 16 (sha256 (BC.pack (label <> show i))) | i <- [1 .. n]]

noWitness :: Scenario
noWitness =
  Scenario
    { scId = "bob-no-witness"
    , scParty = Bob
    , scTitle = "No witness: random Lamport values"
    , scDescription = "Bob has no Charlie signature and feeds random s_j, q_j into the circuit, hoping Alice signs anyway."
    , scGoal = G1
    , scExpected = ExpectDefended
    , scRun = \env say -> do
        w <- newWorld env
        let wit = witnessFor w 5 "example"
            sig = wSig wit
            fake = wit {wSig = sig {csRevealed = junk "s" 32, csOthers = junk "q" 32}}
        say "Bob replaces the revealed secrets s_j and the other halves q_j with random values."
        say "The circuit rebuilds a Lamport public key that no Charlie owns, so its root is not in T: v = 0."
        issue w honestAlice cheatingBob fake >>= aliceRefused say
    }

otherMessage :: Scenario
otherMessage =
  Scenario
    { scId = "bob-other-message"
    , scParty = Bob
    , scTitle = "Valid sigma_C on m, but a different m* in the circuit"
    , scDescription = "Bob holds Charlie's signature on m and feeds m* (one bit flipped) as the circuit's message, hoping to get m* signed."
    , scGoal = G1
    , scExpected = ExpectDefended
    , scRun = \env say -> do
        w <- newWorld env
        let wit = witnessFor w 5 "example"
            m = wMessage wit
            mStar = B.cons (complementBit (B.head m) 7) (B.tail m)
        say ("Charlie signed m = " <> hexStr m <> "; Bob feeds m* = " <> hexStr mStar <> " with the same sigma_C.")
        say "For the flipped bit the circuit pairs the revealed secret with the wrong half of the key, so the leaf, root and membership all fail."
        issue w honestAlice cheatingBob wit {wMessage = mStar} >>= aliceRefused say
    }

foreignKey :: Scenario
foreignKey =
  Scenario
    { scId = "bob-foreign-key"
    , scParty = Bob
    , scTitle = "A self-made Charlie key that is not in T"
    , scDescription = "Bob generates his own Lamport key tree, signs m with it, and claims Charlie's slot in the membership tree."
    , scGoal = G1
    , scExpected = ExpectDefended
    , scRun = \env say -> do
        w <- newWorld env
        let wit = witnessFor w 5 "example"
            own = charlieKeygen dev (sha256 (BC.pack "Bob's own witness key"))
        say "Bob's own key tree has a perfectly valid Lamport signature on m, but its root is not a leaf of T."
        issue w honestAlice cheatingBob wit {wSig = charlieSign own 0 (wMessage wit)} >>= aliceRefused say
    }

forgedLabels :: Scenario
forgedLabels =
  Scenario
    { scId = "bob-forged-labels"
    , scParty = Bob
    , scTitle = "Forged output labels: guess the v = 1 label"
    , scDescription = "Without a witness Bob's evaluation yields the label for v = 0. He replaces it with a guess at the label for v = 1 before committing."
    , scGoal = G1
    , scExpected = ExpectDefended
    , scRun = \env say -> do
        w <- newWorld env
        let wit = witnessFor w 5 "example"
            sig = wSig wit
            fake = wit {wSig = sig {csRevealed = junk "s" 32, csOthers = junk "q" 32}}
            guessV (Var l : rest) = Var (xorL l (Label 0x0123456789abcdef 0xfedcba9876543211)) : rest
            guessV outs = outs
        say "The v = 1 label is W0 xor Delta; Delta is a random 128-bit secret of Alice's (lowest bit 1), so a guess is right with probability 2^-127."
        issue w honestAlice cheatingBob {bobCommitted = guessV} fake >>= aliceRefused say
    }

differentOpening :: Scenario
differentOpening =
  Scenario
    { scId = "bob-different-opening"
    , scParty = Bob
    , scTitle = "Opening a different Z than committed"
    , scDescription = "Bob commits to his output labels Z, learns the seed (and with it every label), then opens a different Z'."
    , scGoal = G1
    , scExpected = ExpectDefended
    , scRun = \env say -> do
        w <- newWorld env
        let wit = witnessFor w 5 "example"
            tamper z = B.cons (B.head z `xor` 1) (B.tail z)
        say "Once the seed is revealed Bob could compute any output label, which is why he must commit first. Here he opens a changed Z'."
        issue w honestAlice cheatingBob {bobOpens = tamper} wit >>= aliceRefused say
    }

inconsistentIKNP :: Scenario
inconsistentIKNP =
  Scenario
    { scId = "bob-iknp-inconsistent"
    , scParty = Bob
    , scTitle = "Inconsistent IKNP columns (learning Alice's IKNP secret)"
    , scDescription = "Bob uses a different choice bit in 64 columns of the IKNP matrix: the first step of learning Alice's secret s, then both labels of his inputs, then Delta (spec §3.4)."
    , scGoal = G1
    , scExpected = ExpectDefended
    , scRun = \env say -> do
        w <- newWorld env
        let wit = witnessFor w 5 "example"
            tamper i u = if i < 64 then B.cons (complementBit (B.head u) 7) (B.tail u) else u
            ot _ rng ch bits = iknpReceiveTampered tamper otGroup rng ch bits
        say "Row 0 of columns 0-63 encodes the opposite choice bit; honest IKNP would let Bob test guesses about s against the tables."
        issue w honestAlice cheatingBob {bobOT = ot} wit >>= aliceRefused say
    }
