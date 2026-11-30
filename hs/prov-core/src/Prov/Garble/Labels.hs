-- | Wire labels, the label PRG, and the garbling hash (spec §3.4).
--
-- __Labels.__ Every wire @w@ has two 128-bit labels, @W⁰@ for value 0 and
-- @W¹@ for value 1. With /free-XOR/ (Kolesnikov-Schneider 2008) every wire
-- uses the same global offset @Δ@: @W¹ = W⁰ ⊕ Δ@. Then the labels of
-- @a ⊕ b@ are simply @A⁰ ⊕ B⁰@ and @A⁰ ⊕ B⁰ ⊕ Δ@, so XOR gates need no
-- table, and NOT is "swap the meaning", i.e. @W⁰ ⊕ Δ@.
--
-- __Point-and-permute.__ The lowest bit of @Δ@ is 1, so @W⁰@ and @W¹@ have
-- different lowest bits ('permuteBit'). That bit tells the evaluator which
-- table row to use without revealing the value: whether @W⁰@ or @W¹@ has
-- lowest bit 0 is random.
--
-- __Determinism (JKO).__ Everything random in a garbling is derived from
-- Alice's seed, so Bob can regenerate it once she reveals the seed (spec §7.2
-- step 5). 'labelAt' gives label number @t@ of the seed's stream:
-- @t = 0@ is @Δ@ (with its lowest bit forced to 1), @t = 1 … nIn@ are the
-- 0-labels of the inputs, and later numbers are fresh labels that a scheme
-- may need. Label @t@ is bytes @16·(t mod 2)…@ of PRG block @⌊t/2⌋@ of
-- "Prov.Crypto.Random" (tag @0x09@). Because it is a pure function of
-- @(seed, t)@, Alice can hand out input labels (by OT) before garbling.
--
-- __Garbling hash.__ @H(L, j) = trunc_128 H(0A ‖ L ‖ u64be(j))@ for one label,
-- and @H(A, B, j) = trunc_128 H(0A ‖ A ‖ B ‖ u64be(j))@ for two (tag @0x0A@,
-- spec §3). @j@ is a gate-specific index ("tweak"), so the same label never
-- hashes the same way in two gates.
module Prov.Garble.Labels
  ( Label (..)
  , xorL
  , zeroLabel
  , permuteBit
  , labelBytes
  , labelFromBytes
  , labelAt
  , deltaOf
  , hash1
  , hash2
  ) where

import qualified Crypto.Hash.SHA256 as SHA
import Data.Bits (shiftL, shiftR, testBit, xor, (.|.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import qualified Data.ByteString.Internal as BI
import qualified Data.ByteString.Unsafe as BU
import Data.Word (Word64, Word8)
import Foreign.Ptr (Ptr)
import Foreign.Storable (pokeByteOff)

import Prov.Crypto.Hash (Tag (TagGarble), tagByte)
import Prov.Crypto.Random (prgBlock)

-- | A 128-bit label as two 64-bit words (high, low), big-endian.
data Label = Label {-# UNPACK #-} !Word64 {-# UNPACK #-} !Word64
  deriving (Eq, Ord, Show)

xorL :: Label -> Label -> Label
xorL (Label a b) (Label c d) = Label (a `xor` c) (b `xor` d)
{-# INLINE xorL #-}

zeroLabel :: Label
zeroLabel = Label 0 0

-- | The point-and-permute bit: the lowest bit of the label.
permuteBit :: Label -> Bool
permuteBit (Label _ lo) = testBit lo 0
{-# INLINE permuteBit #-}

-- | The 16 bytes of a label, big-endian.
labelBytes :: Label -> ByteString
labelBytes l = BI.unsafeCreate 16 (\p -> pokeLabel p 0 l)

-- | Read a label from the first 16 bytes of a byte string.
labelFromBytes :: ByteString -> Label
labelFromBytes bs
  | B.length bs < 16 = error "labelFromBytes: need 16 bytes"
  | otherwise = Label (word64At bs 0) (word64At bs 8)
{-# INLINE labelFromBytes #-}

word64At :: ByteString -> Int -> Word64
word64At bs off =
  (b 0 `shiftL` 56) .|. (b 1 `shiftL` 48) .|. (b 2 `shiftL` 40) .|. (b 3 `shiftL` 32)
    .|. (b 4 `shiftL` 24) .|. (b 5 `shiftL` 16) .|. (b 6 `shiftL` 8) .|. b 7
  where
    b i = fromIntegral (BU.unsafeIndex bs (off + i)) :: Word64
{-# INLINE word64At #-}

-- Write a big-endian Word64 / label at a byte offset. (Byte by byte, so it
-- doesn't depend on the host's endianness.)
pokeWord64 :: Ptr Word8 -> Int -> Word64 -> IO ()
pokeWord64 p off w = mapM_ (\i -> pokeByteOff p (off + i) (fromIntegral (w `shiftR` (56 - 8 * i)) :: Word8)) [0 .. 7]
{-# INLINE pokeWord64 #-}

pokeLabel :: Ptr Word8 -> Int -> Label -> IO ()
pokeLabel p off (Label hi lo) = pokeWord64 p off hi >> pokeWord64 p (off + 8) lo
{-# INLINE pokeLabel #-}

-- | Label number @t@ of the seed's PRG stream (see the module header).
labelAt :: ByteString -> Int -> Label
labelAt seed t = labelFromBytes (B.drop (16 * (t `mod` 2)) (prgBlock seed (fromIntegral (t `div` 2))))

-- | The free-XOR offset @Δ@: label 0, with its lowest bit set to 1.
deltaOf :: ByteString -> Label
deltaOf seed = let Label hi lo = labelAt seed 0 in Label hi (lo .|. 1)

-- | @H(L, j)@. The 25-byte input @0A ‖ L ‖ u64be(j)@ is written straight
-- into a buffer: this is the inner loop of garbling, so it avoids building
-- intermediate byte strings.
hash1 :: Label -> Word64 -> Label
hash1 l j = labelFromBytes $ SHA.hash $ BI.unsafeCreate 25 $ \p -> do
  pokeByteOff p 0 (tagByte TagGarble)
  pokeLabel p 1 l
  pokeWord64 p 17 j

-- | @H(A, B, j)@, likewise (41 bytes).
hash2 :: Label -> Label -> Word64 -> Label
hash2 a b j = labelFromBytes $ SHA.hash $ BI.unsafeCreate 41 $ \p -> do
  pokeByteOff p 0 (tagByte TagGarble)
  pokeLabel p 1 a
  pokeLabel p 17 b
  pokeWord64 p 33 j
