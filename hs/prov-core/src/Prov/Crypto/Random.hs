{-# LANGUAGE CApiFFI #-}

-- | Randomness: an 'Rng' is just "give me this many random bytes".
--
-- Every function that needs randomness (key generation, blinding, garbling)
-- takes an 'Rng' argument instead of reaching for a global generator. Two
-- implementations exist:
--
-- * 'systemRng': real entropy from the C function @getentropy@. Natively that
--   is glibc; under wasm it is wasi-libc, which calls WASI @random_get@, which
--   the browser shim maps to @crypto.getRandomValues@. (The @entropy@ package
--   is not used because it does not build for wasm.)
--
-- * 'seededRng': a deterministic generator, so the same seed always yields
--   the same bytes. Used for test vectors (reproducible keys) and, later, for
--   the garbler, whose garbling must be regenerable from its seed (spec §3.4).
--
-- The seeded generator is SHA-256 in counter mode:
-- block @i@ = @H(09 ‖ seed ‖ u64be(i))@ (tag @0x09@, spec §3).
module Prov.Crypto.Random
  ( Rng
  , systemRng
  , seededRng
  , prgBlock
  , randomInteger
  , randomBelow
  ) where

import Control.Monad (when)
import Data.Bits (shiftR, (.|.), shiftL)
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import qualified Data.ByteString.Internal as BI
import Data.IORef
import Data.Word (Word64, Word8)
import Foreign.C.Error (throwErrno)
import Foreign.C.Types (CInt (..), CSize (..))
import Foreign.Ptr (Ptr, plusPtr)

import Prov.Crypto.Hash (Tag (TagPrg), hashTaggedParts)

-- | A source of random bytes: @rng n@ returns exactly @n@ bytes.
type Rng = Int -> IO ByteString

foreign import capi unsafe "unistd.h getentropy"
  c_getentropy :: Ptr Word8 -> CSize -> IO CInt

-- | Operating-system entropy. @getentropy@ returns at most 256 bytes per
-- call, so larger requests are filled in chunks.
systemRng :: Rng
systemRng n = BI.create n (fill 0)
  where
    fill off p = when (off < n) $ do
      let chunk = min 256 (n - off)
      rc <- c_getentropy (p `plusPtr` off) (fromIntegral chunk)
      when (rc /= 0) (throwErrno "getentropy")
      fill (off + chunk) p

-- | Block @i@ of the PRG stream for @seed@: @H(09 ‖ seed ‖ u64be(i))@.
prgBlock :: ByteString -> Word64 -> ByteString
prgBlock seed i = hashTaggedParts TagPrg [seed, u64be i]

u64be :: Word64 -> ByteString
u64be w = B.pack [fromIntegral (w `shiftR` (8 * s)) | s <- [7, 6 .. 0]]

-- | A deterministic 'Rng' that reads the PRG stream of @seed@ in order.
-- It keeps the unread part of the current block, so @rng 3 >> rng 5@ yields
-- the same bytes as @rng 8@.
seededRng :: ByteString -> IO Rng
seededRng seed = do
  state <- newIORef (0 :: Word64, B.empty)
  let next n = do
        (i, buf) <- readIORef state
        if B.length buf >= n
          then do
            let (out, rest) = B.splitAt n buf
            writeIORef state (i, rest)
            pure out
          else do
            writeIORef state (i + 1, buf <> prgBlock seed i)
            next n
  pure next

-- | A uniform integer in @[0, 2^bits)@.
randomInteger :: Rng -> Int -> IO Integer
randomInteger rng bits = do
  let nbytes = (bits + 7) `div` 8
  bs <- rng nbytes
  let x = B.foldl' (\acc b -> (acc `shiftL` 8) .|. fromIntegral b) 0 bs
  pure (x `shiftR` (8 * nbytes - bits))

-- | A uniform integer in @[0, bound)@, by rejection sampling: draw as many
-- bits as @bound - 1@ has and retry until the draw is below @bound@ (fewer
-- than 2 tries on average).
randomBelow :: Rng -> Integer -> IO Integer
randomBelow rng bound
  | bound <= 0 = error "randomBelow: bound must be positive"
  | otherwise = go
  where
    bits = bitLength (bound - 1)
    go = do
      x <- randomInteger rng bits
      if x < bound then pure x else go

bitLength :: Integer -> Int
bitLength 0 = 0
bitLength x = 1 + bitLength (x `shiftR` 1)
