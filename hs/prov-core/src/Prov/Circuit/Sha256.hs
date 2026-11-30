-- | SHA-256 inside circuits: the vendored Bristol compression function,
-- wrapped with padding, the IV and chaining in the DSL (implementation notes §4.2).
--
-- __Bit order of @circuits/sha256.txt@__ (undocumented upstream, determined
-- empirically in M2 and checked by the test suite against
-- @cryptohash-sha256@): the file reads each value as one big-endian integer
-- and lists its bits /least significant first/. Concretely, with the block
-- @B@ and chaining state @S@ written as bit strings, most significant bit of
-- the first byte first:
--
-- * input wire @i@ for @0 <= i < 512@ carries block bit @511 − i@;
-- * input wire @512 + i@ for @0 <= i < 256@ carries state bit @255 − i@;
-- * output wire @i@ (of the last 256) carries new-state bit @255 − i@.
--
-- In other words, reverse each bit string going in and coming out. Of the
-- 125 combinations of candidate orders tried (identity; full reversal;
-- reversal within each byte; within each 32-bit word; word order reversed),
-- only this one reproduces SHA-256("abc").
--
-- Padding and the IV are constants, so constant folding removes part of the
-- first compression's gates.
module Prov.Circuit.Sha256
  ( Sha256Circuit
  , sha256CircuitFileHash
  , loadSha256Circuit
  , compressBits
  , sha256Bits
  , hashTaggedBits
  , ivBytes
  ) where

import Control.Monad (foldM, unless)
import Data.ByteString (ByteString)
import qualified Data.ByteString as B

import Prov.Circuit.Bristol
import Prov.Circuit.DSL
import Prov.Crypto.Hash (Tag, sha256, tagByte)
import Prov.Wire (hexEncode)

-- | The parsed compression function.
newtype Sha256Circuit = Sha256Circuit Bristol

-- | SHA-256 of the vendored file, as recorded in @circuits/SOURCE.md@.
sha256CircuitFileHash :: ByteString
sha256CircuitFileHash =
  B.pack
    [ 0xbd, 0x0a, 0x91, 0xbb, 0x7e, 0x97, 0xbb, 0x60, 0xc1, 0x46, 0x8f, 0xe8, 0xca, 0xec, 0xc5, 0x46
    , 0xaf, 0x3f, 0x83, 0x2b, 0xd4, 0x15, 0x2d, 0x9c, 0x8c, 0x4e, 0x75, 0x27, 0x41, 0x2d, 0xd1, 0x1d ]

-- | Parse the contents of @circuits/sha256.txt@, after checking its hash, so
-- that a modified or truncated file is rejected instead of silently
-- producing a different circuit.
loadSha256Circuit :: ByteString -> Either String Sha256Circuit
loadSha256Circuit src = do
  let h = sha256 src
  unless (h == sha256CircuitFileHash) $
    Left ("sha256.txt has hash " <> show (hexEncode h) <> ", expected the one in circuits/SOURCE.md")
  br <- parseBristol src
  unless (brInputs br == [512, 256] && brOutputs br == [256]) $ Left "sha256.txt: unexpected input/output widths"
  pure (Sha256Circuit br)

-- | The SHA-256 initial chaining value (FIPS 180-4 §5.3.3).
ivBytes :: ByteString
ivBytes =
  B.pack
    [ 0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85, 0x3c, 0x6e, 0xf3, 0x72, 0xa5, 0x4f, 0xf5, 0x3a
    , 0x51, 0x0e, 0x52, 0x7f, 0x9b, 0x05, 0x68, 0x8c, 0x1f, 0x83, 0xd9, 0xab, 0x5b, 0xe0, 0xcd, 0x19 ]

-- | One compression: @(state, block) ↦ new state@, all in BE bit order.
-- About 22.6k AND gates (fewer if inputs are constant).
compressBits :: Sha256Circuit -> [Bit w] -> [Bit w] -> Build w [Bit w]
compressBits (Sha256Circuit br) st blk
  | length st /= 256 || length blk /= 512 = error "compressBits: need 256 state bits and 512 block bits"
  | otherwise = reverse <$> runBristol br (reverse blk ++ reverse st)

-- | Full SHA-256 of a message of known length (BE bits), returning 256 BE
-- bits. Padding (a 1 bit, zeros, the 64-bit length) is constant, so the
-- number of compressions is @⌈(L + 65) / 512⌉@ and depends only on the length.
sha256Bits :: Sha256Circuit -> [Bit w] -> Build w [Bit w]
sha256Bits c msg = foldM (compressBits c) (constBytesBE ivBytes) (chunks512 padded)
  where
    len = length msg
    zeros = (447 - len) `mod` 512
    padded = msg ++ [Const True] ++ replicate zeros (Const False) ++ constIntegerBE 64 (fromIntegral len)
    chunks512 [] = []
    chunks512 xs = let (a, b) = splitAt 512 xs in a : chunks512 b
    constIntegerBE w x = reverse (constIntegerLE w x)

-- | @H(t ‖ x)@ on bits: the tag byte, then the message.
hashTaggedBits :: Sha256Circuit -> Tag -> [Bit w] -> Build w [Bit w]
hashTaggedBits c t xs = sha256Bits c (constByte (tagByte t) ++ xs)
