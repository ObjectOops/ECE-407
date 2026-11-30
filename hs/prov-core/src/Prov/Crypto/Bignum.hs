{-# LANGUAGE MagicHash #-}
{-# LANGUAGE UnboxedSums #-}

-- | Big-integer helpers on GMP-backed 'Integer': modular exponentiation and
-- inverse, primality testing, and conversions to and from bytes.
--
-- Modular arithmetic uses the @ghc-bignum@ primitives @integerPowMod#@ and
-- @integerRecipMod#@ directly. They call GMP (also in the wasm build), so a
-- 2048-bit exponentiation is fast. Their result type @(# Natural | () #)@ is
-- an /unboxed sum/: either a result or "no result" (for example, no inverse
-- exists); the wrappers below turn it into an ordinary 'Integer' or 'Maybe'.
module Prov.Crypto.Bignum
  ( -- * Modular arithmetic
    powMod
  , recipMod
  , egcd
  , modInvEgcd
    -- * Primes
  , isProbablePrime
  , smallPrimes
    -- * Sizes and bytes
  , bitLength
  , integerToBytes
  , bytesToInteger
  ) where

import Data.Bits (shiftL, shiftR, (.|.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import GHC.Num.Integer (integerLog2, integerPowMod#, integerRecipMod#)

import Prov.Crypto.Random (Rng, randomBelow)

-- | @b^e mod m@ for @e >= 0@, @m > 0@.
powMod :: Integer -> Integer -> Integer -> Integer
powMod b e m
  | m <= 0 = error "powMod: modulus must be positive"
  | e < 0 = error "powMod: negative exponent (use recipMod)"
  | otherwise = case integerPowMod# b e (fromInteger m) of
      (# r | #) -> toInteger r
      (# | () #) -> error "powMod: unexpected failure"

-- | The inverse of @a@ modulo @m@, if @gcd(a, m) = 1@.
recipMod :: Integer -> Integer -> Maybe Integer
recipMod a m
  | m <= 1 = Nothing
  | otherwise = case integerRecipMod# a (fromInteger m) of
      (# r | #) -> Just (toInteger r)
      (# | () #) -> Nothing

-- | Extended Euclid, as in spec §10.4: @egcd a b = (g, x, y)@ with
-- @a*x + b*y = g = gcd a b@. Kept as the readable reference that 'recipMod'
-- is tested against.
egcd :: Integer -> Integer -> (Integer, Integer, Integer)
egcd a 0 = (a, 1, 0)
egcd a b = let (g, x, y) = egcd b (a `mod` b) in (g, y, x - (a `div` b) * y)

-- | The modular inverse via 'egcd' (spec §10.4).
modInvEgcd :: Integer -> Integer -> Maybe Integer
modInvEgcd a n = case egcd (a `mod` n) n of
  (1, x, _) -> Just (x `mod` n)
  _ -> Nothing

-- | The odd primes below 1000, for trial division before Miller-Rabin.
smallPrimes :: [Integer]
smallPrimes = sieve [3, 5 .. 999]
  where
    sieve (p : xs) = p : sieve [x | x <- xs, x `mod` p /= 0]
    sieve [] = []

-- | Miller-Rabin with @rounds@ random bases. A composite passes one round
-- with probability at most 1/4, so 40 rounds give error below 2^-80.
--
-- Write @n - 1 = 2^s * d@ with @d@ odd. For a random base @a@, a prime @n@
-- must satisfy either @a^d ≡ 1@ or @a^(2^r d) ≡ -1 (mod n)@ for some
-- @r < s@ (because the only square roots of 1 modulo a prime are ±1).
isProbablePrime :: Rng -> Int -> Integer -> IO Bool
isProbablePrime rng rounds n
  | n < 2 = pure False
  | n == 2 = pure True
  | even n = pure False
  | any (\p -> n `mod` p == 0) smallPrimes = pure (n `elem` smallPrimes)
  | n < 1000 * 1000 = pure True -- no factor below 1000, so n is prime
  | otherwise = go rounds
  where
    (s, d) = split2 (n - 1) 0
    split2 x k = if even x then split2 (x `div` 2) (k + 1) else (k :: Int, x)
    go 0 = pure True
    go r = do
      a <- (+ 2) <$> randomBelow rng (n - 3) -- a in [2, n - 2]
      if witnessComposite a then pure False else go (r - 1 :: Int)
    witnessComposite a =
      let x = powMod a d n
       in x /= 1 && x /= n - 1 && not (any (== n - 1) (take (s - 1) (drop 1 (iterate sq x))))
    sq x = x * x `mod` n

-- | Number of bits needed to write @x >= 0@ (0 for 0).
bitLength :: Integer -> Int
bitLength x
  | x < 0 = error "bitLength: negative"
  | x == 0 = 0
  | otherwise = fromIntegral (integerLog2 x) + 1

-- | Big-endian encoding in exactly @len@ bytes. Fails if @x@ doesn't fit.
integerToBytes :: Int -> Integer -> ByteString
integerToBytes len x
  | x < 0 || bitLength x > 8 * len = error ("integerToBytes: value does not fit in " <> show len <> " bytes")
  | otherwise = B.pack [fromIntegral (x `shiftR` (8 * i)) | i <- [len - 1, len - 2 .. 0]]

-- | Read a big-endian byte string as a non-negative integer.
bytesToInteger :: ByteString -> Integer
bytesToInteger = B.foldl' (\acc b -> (acc `shiftL` 8) .|. fromIntegral b) 0
