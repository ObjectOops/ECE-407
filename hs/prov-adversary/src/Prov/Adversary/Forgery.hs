-- | Signature-level attacks on RSA-FDH with e = 3, e.g. multiplicative combination of signatures (spec §10.2).
--
-- Textbook RSA is malleable: σ₁σ₂ is a valid signature on m₁m₂. With FDH
-- the signed values are hashes, so the product signs FDH(m₁)·FDH(m₂), which
-- is not the hash of any message an attacker can name (that would mean
-- inverting SHA-256).
module Prov.Adversary.Forgery
  ( forgeryScenarios
  ) where

import Prov.Adversary.Scenario
import Prov.Sig.FDH (fdh, signDigest, verifyDigest)
import Prov.Sig.RSA
import Prov.TestVectors (Fixture (..))

forgeryScenarios :: [Scenario]
forgeryScenarios = [multiply]

multiply :: Scenario
multiply =
  Scenario
    { scId = "bob-multiply-signatures"
    , scParty = Bob
    , scTitle = "Multiplying two signatures (RSA, e = 3)"
    , scDescription = "Bob holds Alice's signatures on two witnessed images and multiplies them, hoping for a signature on a third, unwitnessed image."
    , scGoal = G1
    , scExpected = ExpectDefended
    , scRun = \env say -> do
        w <- newWorld env
        let sk = fxAlice (wFixture w)
            pk = skPublic sk
            n = pkN pk
            k = pkBits pk
            m1 = messageFor "photo-1"
            m2 = messageFor "photo-2"
            product' = signDigest sk m1 * signDigest sk m2 `mod` n
            raw = rsaVerifyRaw pk (fdh k m1 * fdh k m2 `mod` n) product'
            targets = m1 : m2 : [messageFor ("unwitnessed-" <> show i) | i <- [1 :: Int .. 1000]]
            forged = [m | m <- targets, verifyDigest pk m product']
        say "Bob computes sigma = sigma_1 * sigma_2 mod N."
        say ("Without hashing this would be a signature on m_1 * m_2: sigma^3 = FDH(m_1) FDH(m_2) mod N holds: " <> show raw)
        say ("Checked against m_1, m_2 and 1000 messages Bob might want signed: " <> show (length forged) <> " verify.")
        pure $
          if null forged
            then Defended "the product signs FDH(m_1) FDH(m_2), which is the hash of no message Bob can find"
            else AttackSucceeded "the product verifies for a message"
    }
