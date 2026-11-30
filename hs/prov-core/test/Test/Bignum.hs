-- | Big-integer helpers and randomness.
module Test.Bignum (tests) where

import qualified Data.ByteString as B
import Test.Tasty
import Test.Tasty.HUnit
import Test.Tasty.QuickCheck

import Prov.Crypto.Bignum
import Prov.Crypto.Random

tests :: TestTree
tests =
  testGroup
    "Bignum and randomness"
    [ testProperty "powMod agrees with (^) then mod" $ \(Positive m) (NonNegative b) ->
        forAll (choose (0, 200 :: Integer)) $ \e -> powMod b e m === (b ^ e) `mod` m
    , testProperty "recipMod agrees with the spec §10.4 egcd" $ \a (Positive m) ->
        m > 1 ==> recipMod a m === modInvEgcd a m
    , testProperty "recipMod gives an inverse" $ \a (Positive m) ->
        m > 1 ==> case recipMod a m of
          Just x -> (a * x) `mod` m === 1
          Nothing -> property (gcd a m /= 1)
    , testCase "spec §10.4: 2^-1 mod 55 = 28" $ recipMod 2 55 @?= Just 28
    , testCase "Miller-Rabin on known primes and composites" $ do
        rng <- seededRng (B.pack [1])
        results <- mapM (isProbablePrime rng 40) inputs
        zip inputs results @?= zip inputs expectations
    , testProperty "integerToBytes / bytesToInteger round trip" $ \(NonNegative x) ->
        let len = (bitLength x + 7) `div` 8 + 1 in bytesToInteger (integerToBytes len x) === x
    , testCase "integerToBytes is fixed-width big-endian" $
        integerToBytes 4 0x0102 @?= B.pack [0, 0, 1, 2]
    , testCase "systemRng: right length, chunked beyond 256 bytes, not constant" $ do
        a <- systemRng 1000
        b <- systemRng 1000
        B.length a @?= 1000
        assertBool "two draws differ" (a /= b)
        assertBool "not all zero" (B.any (/= 0) a)
    , testCase "seededRng is deterministic and independent of read sizes" $ do
        r1 <- seededRng (B.pack [42])
        r2 <- seededRng (B.pack [42])
        x <- (<>) <$> r1 3 <*> r1 77
        y <- r2 80
        x @?= y
        B.take 32 y @?= prgBlock (B.pack [42]) 0
    , testProperty "randomBelow stays below the bound" $ \(Positive bound) -> ioProperty $ do
        rng <- seededRng (B.pack [7])
        xs <- mapM (const (randomBelow rng bound)) [1 .. 20 :: Int]
        pure (all (\x -> 0 <= x && x < bound) xs)
    ]
  where
    inputs = [2, 3, 4, 561, 41041, 7919, 1000003, 2 ^ (127 :: Int) - 1, 2 ^ (128 :: Int) + 1, (2 ^ (61 :: Int) - 1) * (2 ^ (89 :: Int) - 1)]
    expectations = [True, True, False, False, False, True, True, True, False, False]
