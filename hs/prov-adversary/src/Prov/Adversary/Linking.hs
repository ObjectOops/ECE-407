-- | Unlinkability experiment (G3): Alice runs several sessions and tries to match published signatures to them.
--
-- Alice keeps her whole view of each session j: the blinded value m'_j and
-- her answer s'_j. Later the signatures σ_i are published with their
-- messages m_i (in some order). To link session j to signature i she needs
-- something in her view that only fits one pair. But for /every/ pair
-- there is a blinding factor that explains it:
--
-- @
--   r_ij = s'_j · σ_i⁻¹ mod N,   and then   FDH(m_i) · r_ij³ ≡ m'_j (mod N),
-- @
--
-- because s'_j = m'_j^d, so r_ij³ = m'_j · σ_i⁻³ = m'_j / FDH(m_i). Each
-- r_ij is as likely as any other, since Bob's r is uniform. So all k! ways
-- to match sessions to signatures are equally consistent, and Alice can do
-- no better than guessing (success 1/k for one signature).
module Prov.Adversary.Linking
  ( linkingScenario
  ) where

import Control.Monad (forM, forM_)

import Prov.Adversary.Scenario
import Prov.Crypto.Bignum (recipMod)
import Prov.Protocol.Alice (honestAlice)
import Prov.Protocol.Bob
import Prov.Protocol.Issuance
import Prov.Sig.Blind (blindValue, signBlinded)
import Prov.Sig.FDH (fdh)
import Prov.Sig.RSA
import Prov.TestVectors (Fixture (..))

sessions :: Int
sessions = 3

linkingScenario :: Scenario
linkingScenario =
  Scenario
    { scId = "alice-linking"
    , scParty = Alice
    , scTitle = "Linking published signatures to sessions"
    , scDescription = "Alice runs three sessions, records everything she sees, then tries to tell which published signature came from which session."
    , scGoal = G3
    , scExpected = ExpectDefended
    , scRun = \env say -> do
        w <- newWorld env
        let sk = fxAlice (wFixture w)
            pk = skPublic sk
            n = pkN pk
            names = ["photo-" <> show i | i <- [1 .. sessions]]
        views <- forM (zip [6 ..] names) $ \(leaf, name) -> do
          o <- issue w honestAlice honestBob (witnessFor w leaf name)
          case (outcomeAlice o, outcomeBob o) of
            (Right m', Right res) -> do
              say ("Session for " <> name <> ": Alice saw m' = " <> show m')
              pure (m', signBlinded sk m', messageFor name, bobSignature res)
            _ -> fail ("an honest session failed: " <> aliceView o <> "; " <> bobView o)
        let published = reverse [(m, sigma) | (_, _, m, sigma) <- views] -- order hidden from Alice
            consistent (m'_j, s'_j) (m_i, sigma_i) = case recipMod sigma_i n of
              Just inv -> let r = s'_j * inv `mod` n in blindValue pk (fdh (pkBits pk) m_i) r == m'_j
              Nothing -> False
            table = [[consistent (m', s') pub | pub <- published] | (m', s', _, _) <- views]
        say "For each session j and published signature i, Alice computes r = s'_j / sigma_i and checks FDH(m_i) r^3 = m'_j:"
        forM_ (zip [1 :: Int ..] table) $ \(j, row) ->
          say ("  session " <> show j <> ": " <> unwords [if c then "fits" else "no" | c <- row])
        pure $
          if all and table
            then Defended ("every session fits every signature, so Alice's best guess is right with probability 1/" <> show sessions)
            else AttackSucceeded "some pairing is ruled out, so Alice learns something about which session produced which signature"
    }
