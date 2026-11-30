{-# OPTIONS_GHC -Wno-orphans #-}
{-# LANGUAGE OverloadedStrings #-}

-- | Oblivious transfer: the Schnorr group, GF(2^128), Chou-Orlandi, and
-- IKNP with the KOS check, run as two parties over the in-memory channel.
module Test.OT (tests) where

import Control.Exception (SomeException, fromException)
import Control.Monad (replicateM)
import Data.Bits (complementBit)
import qualified Data.ByteString as B
import System.Info (arch)
import Test.Tasty
import Test.Tasty.HUnit
import Test.Tasty.QuickCheck

import Prov.Crypto.Bignum (bitLength, isProbablePrime, powMod)
import Prov.Crypto.Random (seededRng, systemRng)
import Prov.OT
import Prov.OT.ChouOrlandi (coReceive, coSend)
import Prov.OT.GF128
import Prov.OT.Group
import Prov.OT.IKNP (iknpReceiveTampered, iknpSend, paddedRows)
import Prov.Protocol.Channel

instance Arbitrary GF where
  arbitrary = GF <$> arbitrary <*> arbitrary

-- | Random message pairs and choice bits.
randomOTs :: Int -> IO ([(B.ByteString, B.ByteString)], [Bool])
randomOTs n = do
  pairs <- replicateM n ((,) <$> systemRng 16 <*> systemRng 16)
  bits <- B.unpack <$> systemRng n
  pure (pairs, map odd bits)

-- | Run an OT and check the receiver got exactly the chosen messages.
checkOT :: (Channel -> [(B.ByteString, B.ByteString)] -> IO ()) -> (Channel -> [Bool] -> IO [B.ByteString]) -> Int -> Assertion
checkOT sender receiver n = do
  (pairs, choices) <- randomOTs n
  (ra, rb) <- runParties (\ch -> sender ch pairs) (\ch -> receiver ch choices)
  either (assertFailure . show) pure ra
  got <- either (assertFailure . show) pure rb
  got @?= [if c then m1 else m0 | ((m0, m1), c) <- zip pairs choices]

isProtocolError :: Either SomeException a -> Bool
isProtocolError (Left e) = case fromException e of
  Just (ProtocolError _) -> True
  Nothing -> False
isProtocolError (Right _) = False

tests :: TestTree
tests =
  testGroup
    "Oblivious transfer"
    [ testGroup "Schnorr group"
        [ testCase "sizes, q | p - 1, and g of order q" $ do
            let Group p q g = otGroup
            bitLength p @?= 2048
            bitLength q @?= 256
            (p - 1) `mod` q @?= 0
            assertBool "g /= 1" (g /= 1)
            powMod g q p @?= 1
            elementBytes otGroup @?= 256
        , testCase "p and q are prime" $ do
            rng <- seededRng "group test"
            qOk <- isProbablePrime rng 40 (grQ otGroup)
            pOk <- isProbablePrime rng 8 (grP otGroup)
            assertBool "q prime" qOk
            assertBool "p prime" pOk
        , testCase "the constants are what generateGroup derives from the seed label (native only, slow under wasm)" $
            if arch == "wasm32"
              then pure ()
              else generateGroup groupSeedLabel 2048 256 >>= (@?= otGroup)
        , testCase "decodeElement rejects 1, 0, p - 1 and values outside the subgroup" $ do
            let enc = encodeElement otGroup
                p = grP otGroup
            decodeElement otGroup (enc 1) @?= Nothing
            decodeElement otGroup (enc 0) @?= Nothing
            decodeElement otGroup (enc (p - 1)) @?= Nothing -- order 2
            decodeElement otGroup (enc 2) @?= Nothing -- not in the subgroup (almost surely)
            decodeElement otGroup (enc (grG otGroup)) @?= Just (grG otGroup)
        ]
    , testGroup "GF(2^128)"
        [ testProperty "multiplication is commutative" $ \a b -> gfMul a b === gfMul b a
        , testProperty "multiplication is associative" $ \a b c -> gfMul a (gfMul b c) === gfMul (gfMul a b) c
        , testProperty "multiplication distributes over addition" $ \a b c ->
            gfMul a (gfAdd b c) === gfAdd (gfMul a b) (gfMul a c)
        , testProperty "1 is the identity" $ \a -> gfMul a gfOne === a
        , testCase "x^128 = x^7 + x^2 + x + 1" $ gfPow (GF 0 2) 128 @?= GF 0 0x87
        , testProperty "a^(2^128 - 1) = 1 for a /= 0 (so it is a field)" $ \a ->
            a /= gfZero ==> gfPow a (2 ^ (128 :: Int) - 1) === gfOne
        , testProperty "bytes round trip" $ \a -> gfFromBytes (gfToBytes a) === a
        ]
    , testGroup "Chou-Orlandi"
        [ testCase "20 OTs: the receiver gets exactly the chosen messages" $
            checkOT (coSend otGroup systemRng) (coReceive otGroup systemRng) 20
        , testCase "an invalid A from the sender is rejected by the receiver" $ do
            (_, rb) <- runParties (\ch -> send ch (encodeElement otGroup 1) >> recv ch) (\ch -> coReceive otGroup systemRng ch [True])
            assertBool "receiver rejects A = 1" (isProtocolError rb)
        , testCase "an invalid B from the receiver is rejected by the sender" $ do
            (ra, _) <-
              runParties
                (\ch -> coSend otGroup systemRng ch [("0123456789abcdef", "fedcba9876543210")])
                (\ch -> recv ch >> send ch (encodeElement otGroup (grP otGroup - 1)) >> recv ch)
            assertBool "sender rejects B of order 2" (isProtocolError ra)
        ]
    , testGroup "IKNP with the KOS check"
        [ testCase "1, 7, 8 and 1000 OTs" $
            mapM_ (checkOT (otSend Extension systemRng) (otReceive Extension systemRng)) [1, 7, 8, 1000]
        , testCase "9126 OTs (the dev circuit's input bits)" $
            checkOT (otSend Extension systemRng) (otReceive Extension systemRng) 9126
        , testCase "BaseOT mode through the same interface" $
            checkOT (otSend BaseOT systemRng) (otReceive BaseOT systemRng) 5
        , testCase "padding: m + 128 + 40 rows, rounded up to bytes" $ do
            paddedRows 1 @?= 176
            paddedRows 9126 @?= 9296
        , testCase "a receiver with inconsistent columns is caught by the KOS check" $ do
            (pairs, choices) <- randomOTs 200
            -- Flip row 0 in columns 0..63, i.e. use a different choice bit there:
            -- the first step of learning Alice's secret s bit by bit.
            let tamper i u = if i < 64 then B.cons (complementBit (B.head u) 7) (B.tail u) else u
            (ra, _) <- runParties (\ch -> iknpSend otGroup systemRng ch pairs) (\ch -> iknpReceiveTampered tamper otGroup systemRng ch choices)
            assertBool "sender aborts with a protocol error" (isProtocolError ra)
        , testCase "a truncated u is rejected" $ do
            (ra, _) <-
              runParties
                (\ch -> iknpSend otGroup systemRng ch [("0123456789abcdef", "fedcba9876543210")])
                (\ch -> coSend otGroup systemRng ch (replicate 128 ("0123456789abcdef", "fedcba9876543210")) >> send ch "short" >> recv ch)
            assertBool "sender rejects a short u" (isProtocolError ra)
        ]
    ]
