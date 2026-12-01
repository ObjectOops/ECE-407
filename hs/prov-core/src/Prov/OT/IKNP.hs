-- | IKNP oblivious-transfer extension with the KOS15 consistency check
-- (Ishai-Kilian-Nissim-Petrank, CRYPTO 2003; Keller-Orsini-Scholl,
-- CRYPTO 2015; spec §3.4).
--
-- IKNP turns κ = 128 "base" OTs (Chou-Orlandi, expensive) into any number
-- @m@ of OTs that cost only hashing. The base OTs run with roles reversed:
-- Alice (the extension /sender/) is the base-OT /receiver/.
--
-- @
--   Alice (sender: pairs x⁰ⱼ, x¹ⱼ)                Bob (receiver: choices rⱼ)
--   s ← {0,1}^κ                                   seeds k⁰ᵢ, k¹ᵢ for i < κ
--             ◀──── κ base OTs: Alice learns k^(sᵢ)ᵢ ────
--                                                 r' = r ‖ (κ + 40 random bits)
--                                                 columns tᵢ = G(k⁰ᵢ)
--                                                 uᵢ = tᵢ ⊕ G(k¹ᵢ) ⊕ r'
--             ◀──────────── u₀ … u_(κ−1) ─────────
--   qᵢ = G(k^(sᵢ)ᵢ) ⊕ sᵢ·uᵢ  (= tᵢ ⊕ sᵢ·r')
-- @
--
-- Read the columns as a matrix with one /row/ per OT. Row @j@ satisfies
-- @qⱼ = tⱼ ⊕ r'ⱼ·s@: Alice knows @qⱼ@ and @s@; Bob knows @tⱼ@ and @r'ⱼ@. So
-- Alice can send @y⁰ⱼ = x⁰ⱼ ⊕ H(j, qⱼ)@ and @y¹ⱼ = x¹ⱼ ⊕ H(j, qⱼ ⊕ s)@, and Bob,
-- who knows exactly one of @qⱼ@, @qⱼ ⊕ s@ (namely @tⱼ@), decrypts one of them.
--
-- __Why the KOS check is needed__ (G1). A malicious Bob may use a different
-- @r'@ in different columns. Then a row is @qⱼ = tⱼ ⊕ (cⱼ ∧ s)@ for a vector
-- @cⱼ@ of his choosing, and by guessing one bit of @s@ at a time, and checking
-- the guess against the garbled tables, he could learn all of @s@, hence both
-- labels of every input wire, hence the free-XOR @Δ@: he could then forge the
-- @v = 1@ output. KOS catches this: after receiving @u@, Alice sends random
-- @χⱼ ∈ GF(2^128)@ and Bob must reply with
--
-- @
--   x = Σⱼ χⱼ · r'ⱼ        t = Σⱼ χⱼ · tⱼ        (sums are XORs, in GF(2^128))
-- @
--
-- which Alice checks against @Σⱼ χⱼ · qⱼ = t + x · s@. With consistent
-- columns the equation holds; with inconsistent ones it fails except with
-- small probability. The κ + 40 extra random rows (dropped afterwards) hide
-- Bob's real choice bits inside @x@.
--
-- Hashes (tag @0x0B@, spec §3): @H(j, row) = trunc_128 H(0B ‖ 02 ‖ u64be(j) ‖ row)@.
-- @G@ is the PRG of "Prov.Crypto.Random" (tag @0x09@) keyed by a 16-byte seed.
-- @χ@ is the PRG stream of a fresh 16-byte seed that Alice sends.
--
-- Bit conventions: a column is a byte string with row @j@ at bit @7 − j mod 8@
-- of byte @⌊j/8⌋@ (most significant first). A row is a 'GF' value whose bit
-- @i@ is column @i@.
module Prov.OT.IKNP
  ( kappa
  , statisticalBits
  , paddedRows
    -- * Building blocks (also used by the adversary scenarios)
  , expandSeed
  , transposeColumns
  , rowHash
  , chiValues
  , kosCombine
    -- * Drivers over a channel
  , iknpSend
  , iknpReceive
  , iknpReceiveTampered
  ) where

import Control.Monad (forM_, unless, when)
import Data.Bits (setBit, shiftL, shiftR, testBit, xor, (.|.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import qualified Data.ByteString.Unsafe as BU
import qualified Data.Vector.Unboxed as VU
import qualified Data.Vector.Unboxed.Mutable as MVU
import Data.Word (Word64, Word8)

import Prov.Crypto.Hash (Tag (TagOT), hashTaggedParts, truncBits)
import Prov.Crypto.Random (Rng, prgBlock)
import Prov.OT.ChouOrlandi (coReceive, coSend, otMessageBytes)
import Prov.OT.GF128
import Prov.OT.Group (Group)
import Prov.Protocol.Channel

-- | Number of base OTs (the computational security parameter).
kappa :: Int
kappa = 128

-- | Extra rows for the KOS check's statistical security.
statisticalBits :: Int
statisticalBits = 40

-- | Rows actually used for @m@ OTs: @m + κ + 40@, rounded up to whole bytes.
paddedRows :: Int -> Int
paddedRows m = ((m + kappa + statisticalBits + 7) `div` 8) * 8

-- | @G(k)@: the first @bytes@ bytes of the PRG stream of seed @k@.
expandSeed :: ByteString -> Int -> ByteString
expandSeed k bytes = B.take bytes (B.concat [prgBlock k i | i <- [0 .. fromIntegral ((bytes + 31) `div` 32) - 1]])

-- | Turn κ columns (each @rows/8@ bytes) into @rows@ rows of 128 bits.
transposeColumns :: Int -> [ByteString] -> [GF]
transposeColumns rows cols
  | length cols /= kappa = error "transposeColumns: need kappa columns"
  | otherwise = [GF (hiV VU.! j) (loV VU.! j) | j <- [0 .. rows - 1]]
  where
    (hiV, loV) = runTranspose
    runTranspose =
      let build :: Int -> VU.Vector Word64
          build half = VU.create $ do
            v <- MVU.replicate rows 0
            forM_ (zip [0 ..] (take 64 (drop (64 * half) cols))) $ \(i, col) ->
              forM_ [0 .. rows `div` 8 - 1] $ \byteIx -> do
                let byte = BU.unsafeIndex col byteIx
                forM_ [0 .. 7] $ \k ->
                  when (testBit byte (7 - k)) $
                    MVU.modify v (`setBit` i) (8 * byteIx + k)
            pure v
       in (build 1, build 0)

-- | @H(j, row)@: the 16-byte pad for OT number @j@.
rowHash :: Int -> GF -> ByteString
rowHash j row = truncBits 128 (hashTaggedParts TagOT [B.singleton 2, u64be j, gfToBytes row])

u64be :: Int -> ByteString
u64be w = B.pack [fromIntegral (w `shiftR` s) | s <- [56, 48 .. 0]]

-- | The @χⱼ@ for @rows@ rows, from Alice's challenge seed.
chiValues :: ByteString -> Int -> [GF]
chiValues seed rows = [gfFromBytes (B.drop (16 * (j `mod` 2)) (prgBlock seed (fromIntegral (j `div` 2)))) | j <- [0 .. rows - 1]]

-- | @Σⱼ χⱼ · vⱼ@.
kosCombine :: [GF] -> [GF] -> GF
kosCombine chis vs = foldl' gfAdd gfZero (zipWith gfMul chis vs)

bitsToBytes :: [Bool] -> ByteString
bitsToBytes bs = B.pack (go bs)
  where
    go [] = []
    go xs = let (a, rest) = splitAt 8 xs in byte a : go rest
    byte a = foldl' (\acc (k, b) -> if b then acc .|. (1 `shiftL` (7 - k)) else acc) (0 :: Word8) (zip [0 ..] a)

xorBytes :: ByteString -> ByteString -> ByteString
xorBytes x y = B.pack (B.zipWith xor x y)

-- | Alice's side: send one of each pair of 16-byte messages.
iknpSend :: Group -> Rng -> Channel -> [(ByteString, ByteString)] -> IO ()
iknpSend gr rng ch pairs = do
  let m = length pairs
      rows = paddedRows m
      colBytes = rows `div` 8
  -- Base OTs, roles reversed: Alice receives k^(s_i)_i.
  sBytes <- rng (kappa `div` 8)
  let sBits = [testBit (B.index sBytes (i `div` 8)) (i `mod` 8) | i <- [0 .. kappa - 1]]
      s = GF (word sBits 64) (word sBits 0)
  seeds <- coReceive gr rng ch sBits
  -- Receive u and form the columns q_i = G(k) ⊕ s_i·u_i.
  u <- recv ch
  expectLength "IKNP: u" (kappa * colBytes) u
  let cols =
        [ if sb then xorBytes g ui else g
        | (i, sb, k) <- zip3 [0 ..] sBits seeds
        , let g = expandSeed k colBytes
        , let ui = B.take colBytes (B.drop (i * colBytes) u)
        ]
      qRows = transposeColumns rows cols
  -- KOS check.
  chiSeed <- rng 16
  send ch chiSeed
  reply <- recv ch
  expectLength "IKNP: KOS reply" 32 reply
  let x = gfFromBytes reply
      t = gfFromBytes (B.drop 16 reply)
      chis = chiValues chiSeed rows
  unless (kosCombine chis qRows == gfAdd t (gfMul x s)) $
    protocolError "IKNP: KOS consistency check failed (receiver used inconsistent choice bits)"
  -- Encrypt and send.
  send ch $
    B.concat
      [ xorBytes x0 (rowHash j q) <> xorBytes x1 (rowHash j (gfAdd q s))
      | (j, (x0, x1), q) <- zip3 [0 ..] pairs qRows
      ]
  where
    word bits off = foldl' (\acc i -> if bits !! (off + i) then setBit acc i else acc) 0 [0 .. 63]

-- | Bob's side: receive the chosen message of each pair.
iknpReceive :: Group -> Rng -> Channel -> [Bool] -> IO [ByteString]
iknpReceive = iknpReceiveTampered (\_ u -> u)

-- | Bob's side with a hook that may alter column @uᵢ@ before it is sent
-- (@\i u -> u@ is honest). The adversary scenarios use it to send
-- inconsistent columns, which the KOS check must catch.
iknpReceiveTampered :: (Int -> ByteString -> ByteString) -> Group -> Rng -> Channel -> [Bool] -> IO [ByteString]
iknpReceiveTampered tamper gr rng ch choices = do
  let m = length choices
      rows = paddedRows m
      colBytes = rows `div` 8
  -- Base OTs, roles reversed: Bob sends seed pairs.
  seedPairs <- mapM (const ((,) <$> rng 16 <*> rng 16)) [1 .. kappa]
  coSend gr rng ch seedPairs
  -- r' = r ‖ random padding; columns t_i = G(k0_i); u_i = t_i ⊕ G(k1_i) ⊕ r'.
  padding <- rng (colBytes - m `div` 8)
  let paddingBits = [testBit (B.index padding (k `div` 8)) (k `mod` 8) | k <- [0 .. rows - m - 1]]
      r' = bitsToBytes (choices ++ paddingBits)
      tCols = [expandSeed k0 colBytes | (k0, _) <- seedPairs]
      uCols = [xorBytes (xorBytes t (expandSeed k1 colBytes)) r' | (t, (_, k1)) <- zip tCols seedPairs]
  send ch (B.concat (zipWith tamper [0 ..] uCols))
  -- KOS check reply.
  chiSeed <- recv ch
  expectLength "IKNP: chi seed" 16 chiSeed
  let tRows = transposeColumns rows tCols
      chis = chiValues chiSeed rows
      rBits = choices ++ paddingBits
      x = foldl' gfAdd gfZero [chi | (chi, b) <- zip chis rBits, b]
      t = kosCombine chis tRows
  send ch (gfToBytes x <> gfToBytes t)
  -- Decrypt the chosen messages.
  ys <- recv ch
  expectLength "IKNP: ciphertexts" (m * 2 * otMessageBytes) ys
  pure
    [ xorBytes (rowHash j tRow) (B.take otMessageBytes (B.drop ((2 * j + fromEnum c) * otMessageBytes) ys))
    | (j, c, tRow) <- zip3 [0 ..] choices tRows
    ]
