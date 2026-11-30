-- | RSA key generation with @e = 3@, and the bare signing and verification
-- maps (spec §3.3).
--
-- __Why @p ≡ q ≡ 2 (mod 3)@.__ The public exponent is 3, so we need
-- @gcd(3, φ(N)) = 1@. If @p ≡ 2 (mod 3)@ then @p − 1 ≡ 1 (mod 3)@, so 3 does
-- not divide @p − 1@; likewise for @q@. Then cubing is a permutation of
-- @Z_N^*@, which is exactly what makes Chaum blinding with @r^3@ perfectly
-- hiding (spec §10.2).
--
-- __Why exactly @k@ bits.__ FDH outputs @k − 1@ bits, which is below @N@ only
-- if @N >= 2^(k−1)@. Each prime is drawn with its top two bits set, so
-- @N >= (3/4 · 2^(k/2))^2 = (9/16) · 2^k > 2^(k−1)@.
--
-- Signatures here are on integers already hashed with FDH ("Prov.Sig.FDH");
-- textbook RSA on raw messages is malleable and forgeable (spec §10.2).
--
-- The @dev@ (128-bit) and @poc@ (512-bit) moduli are __toy__ sizes.
module Prov.Sig.RSA
  ( PublicKey (..)
  , PrivateKey (..)
  , publicExponent
  , generateKey
  , generatePrime
  , rsaSignRaw
  , rsaVerifyRaw
  , modulusBytes
  ) where

import Data.Bits (shiftL, (.|.))

import Prov.Crypto.Bignum
import Prov.Crypto.Random (Rng, randomInteger)

-- | @(N, e)@ with @N@ of exactly 'pkBits' bits.
data PublicKey = PublicKey
  { pkN    :: Integer
  , pkE    :: Integer
  , pkBits :: Int  -- ^ k
  }
  deriving (Eq, Show)

data PrivateKey = PrivateKey
  { skPublic :: PublicKey
  , skP      :: Integer
  , skQ      :: Integer
  , skD      :: Integer  -- ^ @3^-1 mod lcm(p − 1, q − 1)@
  }
  deriving (Eq, Show)

publicExponent :: Integer
publicExponent = 3

-- | Bytes needed for a value mod @N@: @⌈k/8⌉@.
modulusBytes :: PublicKey -> Int
modulusBytes pk = (pkBits pk + 7) `div` 8

-- | A random prime of exactly @bits@ bits with its top two bits set and
-- @p ≡ 2 (mod 3)@ (hence @p ≡ 5 (mod 6)@, as it is also odd).
generatePrime :: Rng -> Int -> IO Integer
generatePrime rng bits = do
  x <- randomInteger rng bits
  let top = (3 `shiftL` (bits - 2)) .|. x
      cand = top - (top `mod` 6) + 5 -- round to the next ≡ 5 (mod 6)
  ok <- if bitLength cand == bits then isProbablePrime rng 40 cand else pure False
  if ok then pure cand else generatePrime rng bits

-- | Generate an RSA key with @e = 3@ and a @k@-bit modulus (@k@ even).
generateKey :: Rng -> Int -> IO PrivateKey
generateKey rng k
  | odd k || k < 16 = error "generateKey: k must be even and at least 16"
  | otherwise = do
      p <- generatePrime rng (k `div` 2)
      q <- generatePrime rng (k `div` 2)
      let n = p * q
          lam = lcm (p - 1) (q - 1)
      case recipMod publicExponent lam of
        Just d | p /= q, bitLength n == k ->
          pure (PrivateKey (PublicKey n publicExponent k) p q d)
        _ -> generateKey rng k -- cannot happen for p ≡ q ≡ 2 (mod 3), except p = q

-- | @x^d mod N@.
rsaSignRaw :: PrivateKey -> Integer -> Integer
rsaSignRaw sk x = powMod x (skD sk) (pkN (skPublic sk))

-- | @σ^e ≡ x (mod N)@, with both values in range.
rsaVerifyRaw :: PublicKey -> Integer -> Integer -> Bool
rsaVerifyRaw (PublicKey n e _) x sigma =
  0 <= sigma && sigma < n && 0 <= x && x < n && powMod sigma e n == x
