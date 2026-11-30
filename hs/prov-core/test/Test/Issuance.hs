{-# LANGUAGE OverloadedStrings #-}

-- | Issuance between Alice and Bob over the in-memory channel (spec §7.2),
-- honest and with a cheating Alice.
module Test.Issuance (tests) where

import Control.Exception (SomeException, displayException)
import Data.List (isInfixOf)
import Data.Traversable (mapAccumM)
import System.Info (arch)
import Test.Tasty
import Test.Tasty.HUnit

import Prov.Circuit.DSL (Circuit)
import Prov.Circuit.Provenance (provenanceCircuit)
import Prov.Circuit.Sha256 (Sha256Circuit)
import Prov.Crypto.Hash (imageHash, sha256)
import Prov.Crypto.Random (systemRng)
import Prov.Garble.Garble (Scheme (..))
import Prov.OT (OTMode (..))
import Prov.Profile (dev)
import Prov.Protocol.Alice
import Prov.Protocol.Bob
import Prov.Protocol.Issuance
import Prov.Protocol.JKO (honestOTPairs)
import Prov.Protocol.Messages (noProgress)
import Prov.Sig.FDH (signDigest, verifyDigest)
import Prov.Protocol.Charlie
import Prov.Sig.Lamport (CharlieSig (..), charlieRoot, charlieVerify, messageBits)
import Prov.Sig.Merkle (authPath, treeRoot)
import Prov.Sig.RSA
import Prov.TestVectors (Fixture (..), fixture)
import Prov.Wire (Witness (..))
import qualified Data.ByteString as B

data Setup = Setup
  { suFixture :: Fixture
  , suCircuit :: Circuit
  , suWitness :: Witness
  }

setup :: Sha256Circuit -> IO Setup
setup sha = do
  fx <- fixture dev
  let pk = skPublic (fxAlice fx)
      circ = provenanceCircuit sha dev pk (treeRoot (fxMembership fx))
      w = Witness "dev" (imageHash "example") (B.replicate 8 0x5a) (fxMessage fx) (fxCharlieSig fx) 0 (authPath (fxMembership fx) 0)
  pure (Setup fx circ w)

-- | Run one issuance with the given steps and settings.
issue :: Setup -> Scheme -> OTMode -> AliceSteps -> BobSteps -> IO IssuanceOutcome
issue su scheme mode aSteps bSteps = do
  let sk = fxAlice (suFixture su)
      aCfg = AliceConfig sk (suCircuit su) scheme mode systemRng noProgress
      bCfg = BobConfig dev (skPublic sk) (suCircuit su) scheme mode systemRng noProgress
  issueInMemory aCfg aSteps bCfg bSteps (suWitness su)

expectSuccess :: Setup -> IssuanceOutcome -> Assertion
expectSuccess su (IssuanceOutcome ra rb) = do
  m' <- either (assertFailure . ("Alice failed: " <>) . displayException) pure ra
  res <- either (assertFailure . ("Bob failed: " <>) . displayException) pure rb
  let sk = fxAlice (suFixture su)
      m = fxMessage (suFixture su)
  assertBool "sigma verifies (sigma^3 = FDH(m))" (verifyDigest (skPublic sk) m (bobSignature res))
  bobSignature res @?= signDigest sk m
  m' @?= bobBlinded res

-- | The party failed, and its error mentions the given text.
failedWith :: String -> Either SomeException a -> Assertion
failedWith needle r = case r of
  Left e -> assertBool ("expected an error mentioning " <> show needle <> ", got: " <> displayException e) (needle `isInfixOf` displayException e)
  Right _ -> assertFailure ("expected a failure mentioning " <> show needle)

tests :: Sha256Circuit -> TestTree
tests sha =
  withResource (setup sha) (const (pure ())) $ \getSetup ->
    testGroup
      "Issuance (dev)"
      [ testCase "Charlie: each witness uses the next leaf, verifies, and the tree runs out after 2^h_C" $ do
          su <- getSetup
          let fx = suFixture su
              st0 = newCharlieState (fxCharlie fx) 0 (authPath (fxMembership fx) 0)
              step st _ = case witness st (imageHash "img") (B.replicate 8 1) of
                Right (w, st') -> pure (st', w)
                Left err -> assertFailure err
          (stEnd, ws) <- mapAccumM step st0 [1 .. 16 :: Int]
          map (csLeaf . wSig) ws @?= [0 .. 15]
          assertBool "every sigma_C verifies" (all (\w -> charlieVerify dev (charlieRoot (fxCharlie fx)) (wMessage w) (wSig w)) ws)
          either (const (pure ())) (const (assertFailure "17th signature should fail")) (witness stEnd (imageHash "img") (B.replicate 8 1))
      , testCase "honest, half-gates, IKNP: Bob obtains a valid signature" $ do
          su <- getSetup
          issue su HalfGates Extension honestAlice honestBob >>= expectSuccess su
      , testCase "honest, point-and-permute, IKNP" $ do
          su <- getSetup
          issue su PointPermute Extension honestAlice honestBob >>= expectSuccess su
      , testCase "honest, half-gates, base OT only (native only: slow under wasm)" $
          if arch == "wasm32"
            then pure ()
            else do
              su <- getSetup
              issue su HalfGates BaseOT honestAlice honestBob >>= expectSuccess su
      , testCase "Alice garbles a circuit for a different T: Bob aborts at check (a), before opening" $ do
          su <- getSetup
          let pk = skPublic (fxAlice (suFixture su))
              other = provenanceCircuit sha dev pk (B.take 16 (sha256 "a per-user T"))
          IssuanceOutcome ra rb <- issue su HalfGates Extension honestAlice {aliceGarbles = const other} honestBob
          failedWith "(a)" rb
          failedWith "cancelled" ra
      , testCase "Alice reveals a seed inconsistent with the tables: Bob aborts at check (a)" $ do
          su <- getSetup
          IssuanceOutcome ra rb <- issue su HalfGates Extension honestAlice {aliceReveal = B.map (+ 1)} honestBob
          failedWith "(a)" rb
          failedWith "cancelled" ra
      , testCase "selective failure: Alice corrupts the 1-label of one wire; Bob aborts at (b) whatever his bit is" $ do
          su <- getSetup
          let mBits = messageBits 32 (fxMessage (suFixture su))
              wireWith b = length (takeWhile (/= b) mBits) -- the m bits come first in Bob's input layout
              corrupt i = honestAlice {aliceOTPairs = \d zs -> [if j == i then (m0, B.map (+ 1) m1) else (m0, m1) | (j, (m0, m1)) <- zip [0 :: Int ..] (honestOTPairs d zs)]}
          -- Bob's bit is 0 here: the label he receives is fine, yet he still aborts.
          IssuanceOutcome ra0 rb0 <- issue su HalfGates Extension (corrupt (wireWith False)) honestBob
          failedWith "(b) Alice's OT messages" rb0
          failedWith "cancelled" ra0
          -- Bob's bit is 1 here: the label he receives is corrupted; same abort, same place.
          IssuanceOutcome ra1 rb1 <- issue su HalfGates Extension (corrupt (wireWith True)) honestBob
          failedWith "(b) Alice's OT messages" rb1
          failedWith "cancelled" ra1
      , testCase "selective failure with base OT (native only)" $
          if arch == "wasm32"
            then pure ()
            else do
              su <- getSetup
              let corrupt0 = honestAlice {aliceOTPairs = \d zs -> case honestOTPairs d zs of ((m0, m1) : rest) -> (m0, B.map (+ 1) m1) : rest; [] -> []}
              IssuanceOutcome _ rb <- issue su HalfGates BaseOT corrupt0 honestBob
              failedWith "(b) Alice's OT messages" rb
      , testCase "Alice uses OT randomness not derived from the seed: Bob aborts at (b)" $ do
          su <- getSetup
          IssuanceOutcome _ rb <- issue su HalfGates Extension honestAlice {aliceOTRng = \_ -> pure systemRng} honestBob
          failedWith "(b) Alice's OT messages" rb
      , testCase "Alice returns a wrong s': Bob's unblind check catches it" $ do
          su <- getSetup
          IssuanceOutcome _ rb <- issue su HalfGates Extension honestAlice {aliceSign = \sk x -> signBlinded' sk x + 1} honestBob
          failedWith "wrong s'" rb
      , testCase "Bob without a witness (who skips his own check) is refused by Alice: v = 0" $ do
          su <- getSetup
          let noWitness = honestBob {bobInputs = \p w r -> map not (bobInputs honestBob p w r), bobCheck = \_ -> pure (Right ())}
          IssuanceOutcome ra _ <- issue su HalfGates Extension honestAlice noWitness
          failedWith "v = 0" ra
      ]
  where
    signBlinded' sk x = aliceSign honestAlice sk x
