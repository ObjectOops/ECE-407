-- | Charlie's signatures: Lamport one-time signatures whose keys are derived
-- from a seed, collected under a Merkle tree (spec §3.1).
--
-- __One-time key for leaf @i@.__ For each message bit position @j ∈ [1, n]@
-- and bit value @b ∈ {0, 1}@:
--
-- * secret @sk_{i,j,b} = trunc_128 HMAC(seed_C, 00 ‖ u32be(i) ‖ u16be(j) ‖ u8(b))@
-- * public @pk_{i,j,b} = trunc_128 H(01 ‖ sk_{i,j,b})@
--
-- The spec writes the HMAC input as @00‖i‖j‖b@; this module fixes the byte
-- widths shown above. @j@ is 1-based, as in the spec. Because every secret is
-- recomputed from @seed_C@ (a PRF, as in the Goldreich/Katz-Lindell stateless
-- scheme), Charlie stores only the seed.
--
-- __Leaf.__ @L_i = trunc_128 H(02 ‖ pk_{i,1,0} ‖ pk_{i,1,1} ‖ … ‖ pk_{i,n,0} ‖ pk_{i,n,1})@,
-- and the leaves form a Merkle tree ("Prov.Sig.Merkle") with root @R_C@.
--
-- __Message bits.__ @m_1@ is the most significant bit of the first byte of
-- @m@ (see 'messageBits').
--
-- __Signing__ @m@ with leaf @i@ reveals, for each @j@, the secret for bit
-- @m_j@ and the /public/ value of the other half, plus the Merkle path. A
-- verifier hashes the revealed secrets, rebuilds the whole one-time public
-- key, then the leaf, then the root. Any wrong value changes the root, so
-- no per-bit comparisons are needed.
--
-- __Never sign twice with one leaf__: two messages that differ at bit @j@
-- reveal both secrets at @j@, which lets anyone forge. Choosing the next
-- unused leaf (and remembering it) is the caller's job.
module Prov.Sig.Lamport
  ( -- * One-time keys
    messageBits
  , skValue
  , pkValue
  , oneTimePublicKey
  , leafHash
    -- * Charlie's key tree
  , CharlieKey (..)
  , charlieKeygen
  , charlieRoot
    -- * Signatures
  , CharlieSig (..)
  , charlieSign
  , sigRoot
  , charlieVerify
  ) where

import Data.Bits (shiftR, testBit)
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import Data.Word (Word16, Word32)

import Prov.Crypto.Hash (Tag (..), hashTagged, hashTaggedParts, hmacSha256, tagByte, truncBits)
import Prov.Profile
import Prov.Sig.Merkle

-- | The first @n@ bits of @m@, most significant bit first: @[m_1, …, m_n]@.
messageBits :: Int -> ByteString -> [Bool]
messageBits n m
  | 8 * B.length m < n = error "messageBits: message too short"
  | otherwise = [testBit (B.index m (k `div` 8)) (7 - k `mod` 8) | k <- [0 .. n - 1]]

-- | @sk_{i,j,b}@ (16 bytes), with @j@ 1-based.
skValue :: ByteString -> Int -> Int -> Bool -> ByteString
skValue seed i j b =
  truncBits lambdaBits (hmacSha256 seed (B.concat [B.singleton (tagByte TagLamportSk), u32be i, u16be j, B.singleton (if b then 1 else 0)]))

-- | @pk = trunc_128 H(01 ‖ sk)@.
pkValue :: ByteString -> ByteString
pkValue sk = truncBits lambdaBits (hashTagged TagLamportPk sk)

-- | The one-time public key of leaf @i@: @[(pk_{i,j,0}, pk_{i,j,1}) | j <- [1..n]]@.
oneTimePublicKey :: Profile -> ByteString -> Int -> [(ByteString, ByteString)]
oneTimePublicKey p seed i =
  [(pkValue (skValue seed i j False), pkValue (skValue seed i j True)) | j <- [1 .. digestBits p]]

-- | @L = trunc_128 H(02 ‖ pk_{1,0} ‖ pk_{1,1} ‖ …)@.
leafHash :: [(ByteString, ByteString)] -> ByteString
leafHash pairs = truncBits lambdaBits (hashTaggedParts TagLamportLeaf (concatMap (\(a, b) -> [a, b]) pairs))

-- | Charlie's signing key: the seed and the tree of all @2^h_C@ leaves.
data CharlieKey = CharlieKey
  { ckProfile :: Profile
  , ckSeed    :: ByteString
  , ckTree    :: MerkleTree
  }
  deriving (Eq, Show)

-- | Derive the whole key tree from @seed_C@. Deterministic. Costs about
-- @2^h_C × 4n@ hashes: instant for @dev@, tens of seconds for @poc@.
charlieKeygen :: Profile -> ByteString -> CharlieKey
charlieKeygen p seed =
  CharlieKey p seed (buildTree [leafHash (oneTimePublicKey p seed i) | i <- [0 .. 2 ^ charlieHeight p - 1]])

-- | @R_C@, which Charlie registers with Alice.
charlieRoot :: CharlieKey -> ByteString
charlieRoot = treeRoot . ckTree

-- | @σ_C = (i_C, (sk_{i_C,j,m_j})_j, (pk_{i_C,j,1-m_j})_j, π_C)@ (spec §3.1).
data CharlieSig = CharlieSig
  { csLeaf     :: Int           -- ^ @i_C@
  , csRevealed :: [ByteString]  -- ^ @s_j = sk_{i_C,j,m_j}@ (the circuit's @s_1..s_n@)
  , csOthers   :: [ByteString]  -- ^ @q_j = pk_{i_C,j,1-m_j}@ (the circuit's @q_1..q_n@)
  , csPath     :: [ByteString]  -- ^ @π_C@, bottom first
  }
  deriving (Eq, Show)

-- | Sign the @n@-bit digest @m@ with leaf @i@. The caller must never reuse @i@.
charlieSign :: CharlieKey -> Int -> ByteString -> CharlieSig
charlieSign (CharlieKey p seed tree) i m
  | i < 0 || i >= 2 ^ charlieHeight p = error "charlieSign: leaf index out of range"
  | otherwise =
      CharlieSig
        { csLeaf = i
        , csRevealed = [skValue seed i j b | (j, b) <- zip [1 ..] bits]
        , csOthers = [pkValue (skValue seed i j (not b)) | (j, b) <- zip [1 ..] bits]
        , csPath = authPath tree i
        }
  where
    bits = messageBits (digestBits p) m

-- | The root implied by a signature on @m@, or 'Nothing' if it is malformed
-- (wrong lengths or index). This is the computation the circuit performs
-- (spec §7.1 steps 1–3).
sigRoot :: Profile -> ByteString -> CharlieSig -> Maybe ByteString
sigRoot p m (CharlieSig i revealed others path)
  | length revealed /= n || length others /= n = Nothing
  | length path /= charlieHeight p = Nothing
  | i < 0 || i >= 2 ^ charlieHeight p = Nothing
  | any ((/= lambdaBytes) . B.length) (revealed ++ others ++ path) = Nothing
  | otherwise = Just (rootFromPath (leafHash pairs) i path)
  where
    n = digestBits p
    pairs =
      [ if b then (q, pkValue s) else (pkValue s, q)
      | (b, s, q) <- zip3 (messageBits n m) revealed others
      ]

-- | Does @σ_C@ verify for @m@ under root @R_C@?
charlieVerify :: Profile -> ByteString -> ByteString -> CharlieSig -> Bool
charlieVerify p rootC m sig = sigRoot p m sig == Just rootC

u32be :: Int -> ByteString
u32be i = B.pack [fromIntegral (w `shiftR` s) | s <- [24, 16, 8, 0]]
  where
    w = fromIntegral i :: Word32

u16be :: Int -> ByteString
u16be j = B.pack [fromIntegral (w `shiftR` 8), fromIntegral w]
  where
    w = fromIntegral j :: Word16
