-- | Malicious-Alice scenarios against blindness and unlinkability (G2, G3): garbling a different circuit, a stale or per-user T, corrupted OT labels (selective failure), a seed inconsistent with the tables, a bad signature, and the malformed-modulus limitation (spec §11.3).
--
-- Alice's attacks on privacy succeed only if Bob opens his commitment (then
-- she decodes his output labels with her garbling). Bob's JKO check (spec
-- §7.2 step 5) runs before that, so "defended" means Bob aborted first.
module Prov.Adversary.Alice
  ( aliceScenarios
  ) where

import Control.Monad (forM)
import Data.Bits (shiftL, (.|.))
import qualified Data.ByteString as B
import qualified Data.ByteString.Char8 as BC
import Data.List (isInfixOf)

import Prov.Adversary.Scenario
import Prov.Circuit.DSL (Bit (..), Circuit (..), constBits)
import Prov.Circuit.Provenance (provenanceCircuit)
import Prov.Crypto.Bignum (bitLength, isProbablePrime, powMod)
import Prov.Crypto.Hash (sha256)
import Prov.Crypto.Random (Rng, randomInteger, seededRng)
import Prov.Garble.Garble (Scheme (..))
import Prov.OT (OTMode (..))
import Prov.Profile (dev, digestBits, rsaBits)
import Prov.Protocol.Alice
import Prov.Protocol.Bob
import Prov.Protocol.Issuance
import Prov.Protocol.JKO (honestOTPairs)
import Prov.Protocol.Messages (noProgress)
import Prov.Crypto.Random (systemRng)
import Prov.Sig.FDH (fdh)
import Prov.Sig.Lamport (messageBits)
import Prov.Sig.Merkle (treeRoot)
import Prov.Sig.RSA
import Prov.TestVectors (Fixture (..))
import Prov.Wire (Witness (..))

aliceScenarios :: [Scenario]
aliceScenarios = [wrongCircuit, perUserT, selectiveFailure, inconsistentSeed, wrongSignature, malformedModulus]

-- | Defended if Bob aborted at his JKO check with the given marker, before opening.
bobAbortedAt :: String -> Log -> IssuanceOutcome -> IO Result
bobAbortedAt marker say o = do
  say (bobView o)
  say (aliceView o)
  pure $ case outcomeBob o of
    Left e
      | ("JKO check failed" `isInfixOf` brief e) && (marker `isInfixOf` brief e) ->
          Defended ("Bob aborted at check " <> marker <> " before opening his commitment; Alice learned nothing")
    _ -> AttackSucceeded "Bob opened his commitment to a cheating Alice"

wrongCircuit :: Scenario
wrongCircuit =
  Scenario
    { scId = "alice-wrong-circuit"
    , scParty = Alice
    , scTitle = "Garbling a circuit that outputs m instead of m'"
    , scDescription = "Alice garbles a circuit with the same inputs that outputs (1, m): if Bob opened, she would read his message directly."
    , scGoal = G2
    , scExpected = ExpectDefended
    , scRun = \env say -> do
        w <- newWorld env
        let k = rsaBits dev
            n = digestBits dev
            honest = wCircuit w
            leak = Circuit (circInputs honest) (circOutputs honest) (\ins -> pure (Const True : take n ins ++ constBits (replicate (k - n) False)))
        say "Alice's garbled tables encode a circuit that copies Bob's message bits to the output."
        issue w honestAlice {aliceGarbles = const leak} honestBob (witnessFor w 5 "example") >>= bobAbortedAt "(a)" say
    }

perUserT :: Scenario
perUserT =
  Scenario
    { scId = "alice-per-user-t"
    , scParty = Alice
    , scTitle = "A stale or per-user T (tagging, partitioning)"
    , scDescription = "Alice garbles C_{N,T'} for a T' that contains only one suspected Charlie, to learn from success or failure whether Bob's witness is that Charlie (spec §10.5)."
    , scGoal = G3
    , scExpected = ExpectDefended
    , scRun = \env say -> do
        w <- newWorld env
        let pk = skPublic (fxAlice (wFixture w))
            tPrime = B.take 16 (sha256 (BC.pack "a tree with only the suspected Charlie"))
        say "Bob regenerates the garbling from the seed for the publicly logged T, not for whatever Alice used."
        issue w honestAlice {aliceGarbles = const (provenanceCircuit (envSha env) dev pk tPrime)} honestBob (witnessFor w 5 "example") >>= bobAbortedAt "(a)" say
    }

selectiveFailure :: Scenario
selectiveFailure =
  Scenario
    { scId = "alice-selective-failure"
    , scParty = Alice
    , scTitle = "Selective failure: corrupting one OT label"
    , scDescription = "Alice corrupts only the 1-label of one input wire. With a check on the received label alone, Bob would abort exactly when his bit is 1, revealing it. Bob replays her whole OT instead (spec §7.2 step 5)."
    , scGoal = G2
    , scExpected = ExpectDefended
    , scRun = \env say -> do
        w <- newWorld env
        let wit = witnessFor w 5 "example"
            mBits = messageBits (digestBits dev) (wMessage wit)
            wireWith b = length (takeWhile (/= b) mBits)
            corrupt i = honestAlice {aliceOTPairs = \d zs -> [if j == i then (m0, B.map (+ 1) m1) else (m0, m1) | (j, (m0, m1)) <- zip [0 :: Int ..] (honestOTPairs d zs)]}
        results <- forM [False, True] $ \b -> do
          let i = wireWith b
          say ("Session with the 1-label of wire " <> show i <> " corrupted (Bob's bit there is " <> show (fromEnum b) <> "):")
          o <- issue w (corrupt i) honestBob wit
          say ("  " <> bobView o)
          pure (either (\e -> "JKO check failed" `isInfixOf` brief e && "(b)" `isInfixOf` brief e) (const False) (outcomeBob o))
        pure $
          if and results
            then Defended "Bob aborted at check (b) whether his bit was 0 or 1, so the abort reveals nothing"
            else AttackSucceeded "Bob's behaviour depended on his input bit"
    }

inconsistentSeed :: Scenario
inconsistentSeed =
  Scenario
    { scId = "alice-inconsistent-seed"
    , scParty = Alice
    , scTitle = "A seed inconsistent with the tables"
    , scDescription = "Alice garbles with one seed and reveals another, hoping Bob accepts tables he cannot regenerate."
    , scGoal = G2
    , scExpected = ExpectDefended
    , scRun = \env say -> do
        w <- newWorld env
        say "The revealed seed regenerates different tables, so the hash of the received stream does not match."
        issue w honestAlice {aliceReveal = B.map (+ 1)} honestBob (witnessFor w 5 "example") >>= bobAbortedAt "(a)" say
    }

wrongSignature :: Scenario
wrongSignature =
  Scenario
    { scId = "alice-wrong-signature"
    , scParty = Alice
    , scTitle = "Returning a wrong s'"
    , scDescription = "Alice runs the protocol honestly but answers with s' + 1 instead of m'^d."
    , scGoal = Correctness
    , scExpected = ExpectDefended
    , scRun = \env say -> do
        w <- newWorld env
        o <- issue w honestAlice {aliceSign = \sk x -> aliceSign honestAlice sk x + 1} honestBob (witnessFor w 5 "example")
        say (bobView o)
        pure $ case outcomeBob o of
          Left e | "wrong s'" `isInfixOf` brief e -> Defended "Bob's check sigma^3 = FDH(m) after unblinding failed, so he knows Alice misbehaved"
          _ -> AttackSucceeded "Bob accepted a wrong signature"
    }

-- | A random prime of exactly @bits@ bits, top two bits set, congruent to @r@ mod 6.
primeMod6 :: Rng -> Int -> Integer -> IO Integer
primeMod6 rng bits r = do
  x <- randomInteger rng bits
  let top = x .|. (3 `shiftL` (bits - 2))
      cand = top - (top `mod` 6) + r
  ok <- if bitLength cand == bits then isProbablePrime rng 40 cand else pure False
  if ok then pure cand else primeMod6 rng bits r

malformedModulus :: Scenario
malformedModulus =
  Scenario
    { scId = "alice-malformed-modulus"
    , scParty = Alice
    , scTitle = "A malformed modulus with 3 | phi(N)"
    , scDescription = "Alice publishes N = pq with p = 1 (mod 3). Cubing is then not a permutation, so m' = FDH(m) r^3 keeps the cubic-residue class of FDH(m) mod p, which Alice can compute: about 1.6 bits about Bob's message per session."
    , scGoal = G2
    , scExpected = KnownLimitation "§11.3"
    , scRun = \env say -> do
        rng <- seededRng (sha256 (BC.pack "malformed modulus"))
        let half = rsaBits dev `div` 2
        p <- primeMod6 rng half 1 -- p = 1 (mod 3): 3 divides p - 1
        q <- primeMod6 rng half 5 -- q = 2 (mod 3), as usual
        let pk = PublicKey (p * q) 3 (rsaBits dev)
            sk = PrivateKey pk p q 0 -- no valid d exists for e = 3; Alice sends junk instead of s'
            -- The cubic character: x^((p-1)/3) mod p is one of the three cube roots of 1,
            -- and it is the same for x and x * r^3.
            character x = powMod (x `mod` p) ((p - 1) `div` 3) p
            classOf name = character (fdh (rsaBits dev) (messageFor name))
            pool = ["decoy-" <> show i | i <- [1 :: Int .. 100]]
            pick taken = take 1 [d | d <- pool, classOf d `notElem` map classOf taken]
            secretName = "secret-photo"
            decoys = let d1 = pick [secretName] in d1 ++ pick (secretName : d1)
            candidates = secretName : decoys
        say ("Alice's N has p = 1 (mod 3); Bob has no way to tell from N alone (spec §11.3).")
        say ("Alice suspects Bob's image is one of " <> show candidates <> ", which fall in different cubic-residue classes mod p.")
        w0 <- newWorld env
        let w = w0 {wCircuit = provenanceCircuit (envSha env) dev pk (treeRoot (fxMembership (wFixture w0)))}
            aCfg = AliceConfig sk (wCircuit w) HalfGates Extension systemRng noProgress
            bCfg = BobConfig dev pk (wCircuit w) HalfGates Extension systemRng noProgress
        o <- issueInMemory aCfg honestAlice {aliceSign = \_ _ -> 0} bCfg honestBob (witnessFor w 5 secretName)
        say (bobView o)
        say "Bob notices only after unblinding (no d exists for e = 3, so Alice can take a cube root of m' only if it is a cube; here she sends junk); by then he has opened his commitment and Alice holds m'."
        case outcomeAlice o of
          Left e -> pure (Defended ("Alice never saw m': " <> brief e))
          Right m' -> do
            let matching = [c | c <- candidates, classOf c == character m']
            say ("Alice computes the character of m' and of FDH(m) for each candidate; matching: " <> show matching)
            pure $
              if matching == [secretName]
                then AttackSucceeded "Alice identified Bob's image among the candidates from m' alone: blindness fails for a malformed N"
                else Defended "the character did not single out Bob's image"
    }
