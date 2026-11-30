-- | Arithmetic in the field GF(2^128), used by the KOS15 consistency check
-- in "Prov.OT.IKNP" (spec §3.4).
--
-- An element is a polynomial of degree below 128 with coefficients in
-- {0, 1}; bit @i@ is the coefficient of @x^i@ (bits 0–63 in the low word,
-- 64–127 in the high word). Addition is XOR. Multiplication is polynomial
-- multiplication modulo the irreducible polynomial
-- @x^128 + x^7 + x^2 + x + 1@ (the one AES-GCM uses, here in plain rather
-- than GCM's reflected bit order).
--
-- 'gfMul' is the textbook method (Horner's rule): walk @b@'s bits from the
-- top; at each step multiply the running result by @x@ (a left shift, and if
-- a bit falls off the top, XOR in @x^7 + x^2 + x + 1@, because
-- @x^128 ≡ x^7 + x^2 + x + 1@), then add @a@ if the bit is set. That is 128
-- cheap steps per multiplication, fast enough for the ~37k multiplications
-- of a @poc@ check.
module Prov.OT.GF128
  ( GF (..)
  , gfZero
  , gfOne
  , gfAdd
  , gfMul
  , gfPow
  , gfFromBytes
  , gfToBytes
  ) where

import Data.Bits (shiftL, shiftR, testBit, xor, (.&.), (.|.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import Data.Word (Word64)

-- | @GF hi lo@.
data GF = GF {-# UNPACK #-} !Word64 {-# UNPACK #-} !Word64
  deriving (Eq, Show)

gfZero, gfOne :: GF
gfZero = GF 0 0
gfOne = GF 0 1

gfAdd :: GF -> GF -> GF
gfAdd (GF a b) (GF c d) = GF (a `xor` c) (b `xor` d)
{-# INLINE gfAdd #-}

-- | Multiply by @x@ and reduce.
timesX :: GF -> GF
timesX (GF hi lo) =
  let carry = testBit hi 63
      hi' = (hi `shiftL` 1) .|. (lo `shiftR` 63)
      lo' = lo `shiftL` 1
   in if carry then GF hi' (lo' `xor` 0x87) else GF hi' lo'
{-# INLINE timesX #-}

gfMul :: GF -> GF -> GF
gfMul a (GF bh bl) = goLo (goHi gfZero 63) 63
  where
    goHi acc i
      | i < 0 = acc
      | otherwise = goHi (step acc (testBit bh i)) (i - 1 :: Int)
    goLo acc i
      | i < 0 = acc
      | otherwise = goLo (step acc (testBit bl i)) (i - 1 :: Int)
    step acc bit = let acc' = timesX acc in if bit then gfAdd acc' a else acc'

-- | @a^e@ by square-and-multiply (used by the tests).
gfPow :: GF -> Integer -> GF
gfPow _ 0 = gfOne
gfPow a e
  | even e = let h = gfPow a (e `div` 2) in gfMul h h
  | otherwise = gfMul a (gfPow a (e - 1))

-- | 16 bytes, big-endian: the high word first.
gfFromBytes :: ByteString -> GF
gfFromBytes bs
  | B.length bs < 16 = error "gfFromBytes: need 16 bytes"
  | otherwise = GF (word 0) (word 8)
  where
    word off = B.foldl' (\acc x -> (acc `shiftL` 8) .|. fromIntegral x) 0 (B.take 8 (B.drop off bs))

gfToBytes :: GF -> ByteString
gfToBytes (GF hi lo) = B.pack [fromIntegral ((w `shiftR` s) .&. 0xff) | w <- [hi, lo], s <- [56, 48 .. 0]]
