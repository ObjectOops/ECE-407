-- | Full-domain hash @FDH_N@ and the RSA-FDH signature on a digest (spec §3.3).
--
-- @FDH_N(m)@ is the first @k − 1@ bits of
-- @H(05 ‖ m ‖ 00) ‖ H(05 ‖ m ‖ 01) ‖ …@, read as a big-endian integer. The
-- counter is one byte. With @k − 1@ bits the value is always below @N@
-- (which has exactly @k@ bits, see "Prov.Sig.RSA"), so no reduction is needed.
--
-- Example sizes: @dev@ (k = 128) needs one block and keeps 127 of its 256
-- bits; @poc@ (k = 512) needs two blocks (511 bits).
--
-- Hashing first is what stops the algebraic attacks on textbook RSA: the
-- product of two signatures is a signature on the product of two FDH values,
-- which is not the FDH value of any message we can name (spec §10.2).
module Prov.Sig.FDH
  ( fdh
  , signDigest
  , verifyDigest
  ) where

import Data.Bits (shiftR)
import Data.ByteString (ByteString)
import qualified Data.ByteString as B

import Prov.Crypto.Bignum (bytesToInteger)
import Prov.Crypto.Hash (Tag (TagFdh), hashTaggedParts)
import Prov.Sig.RSA

-- | @FDH_N(m)@ for a modulus of @k@ bits.
fdh :: Int -> ByteString -> Integer
fdh k m = bytesToInteger stream `shiftR` (8 * B.length stream - (k - 1))
  where
    blocks = (k - 1 + 255) `div` 256
    stream = B.concat [hashTaggedParts TagFdh [m, B.singleton (fromIntegral c)] | c <- [0 .. blocks - 1]]

-- | Alice's (unblinded) signature @σ = FDH_N(m)^d mod N@. Used for tests
-- and test vectors; in the protocol Alice only ever signs blinded values.
signDigest :: PrivateKey -> ByteString -> Integer
signDigest sk m = rsaSignRaw sk (fdh (pkBits (skPublic sk)) m)

-- | Victor's check: @σ^3 ≡ FDH_N(m) (mod N)@.
verifyDigest :: PublicKey -> ByteString -> Integer -> Bool
verifyDigest pk m = rsaVerifyRaw pk (fdh (pkBits pk) m)
