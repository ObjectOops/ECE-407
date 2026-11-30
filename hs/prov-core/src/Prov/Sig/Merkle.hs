-- | Merkle trees and authentication paths: Charlie's key tree and Alice's
-- membership tree (spec §3.1, §3.2).
--
-- A tree of height @h@ has @2^h@ leaves of 16 bytes (λ = 128 bits). An
-- internal node is @trunc_128 H(03 ‖ left ‖ right)@.
--
-- __Path convention.__ An authentication path lists the sibling hashes from
-- the leaf level upward (bottom first), so it has @h@ entries. At level @t@
-- (counting from 0 at the leaves), bit @t@ of the leaf index (least
-- significant bit first) says which side the current node is on:
-- bit 0 means it is the left child, so the parent is @node(current, sibling)@;
-- bit 1 means it is the right child, so the parent is @node(sibling, current)@.
-- The issuance circuit (spec §7.1 step 3) uses the same convention, choosing
-- the order with a multiplexer on each index bit.
--
-- Worked example (height 2, leaves @L0 L1 L2 L3@): the path for index 2
-- (binary @10@) is @[L3, node(L0, L1)]@. Bit 0 of 2 is 0, so first compute
-- @a = node(L2, L3)@; bit 1 is 1, so the root is @node(node(L0, L1), a)@.
module Prov.Sig.Merkle
  ( MerkleTree
  , nodeHash
  , buildTree
  , treeHeight
  , treeRoot
  , treeLeaves
  , authPath
  , rootFromPath
    -- * Alice's membership tree (spec §3.2)
  , memberLeaf
  , buildMembershipTree
  ) where

import Data.Bits (popCount, testBit, xor)
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import qualified Data.Vector as V

import Prov.Crypto.Hash (Tag (..), hashTagged, hashTaggedParts, truncBits)
import Prov.Crypto.Random (Rng)
import Prov.Profile (lambdaBits, lambdaBytes)

-- | All levels of a tree: index 0 holds the leaves, the last level holds
-- only the root.
newtype MerkleTree = MerkleTree (V.Vector (V.Vector ByteString))
  deriving (Eq, Show)

-- | @trunc_128 H(03 ‖ left ‖ right)@.
nodeHash :: ByteString -> ByteString -> ByteString
nodeHash l r = truncBits lambdaBits (hashTaggedParts TagMerkleNode [l, r])

-- | Build a tree over a power-of-two number of 16-byte leaves.
buildTree :: [ByteString] -> MerkleTree
buildTree leaves
  | null leaves || not (isPow2 (length leaves)) = error "buildTree: leaf count must be a power of two"
  | any ((/= lambdaBytes) . B.length) leaves = error "buildTree: leaves must be 16 bytes"
  | otherwise = MerkleTree (V.fromList (go (V.fromList leaves)))
  where
    go lvl
      | V.length lvl == 1 = [lvl]
      | otherwise = lvl : go (V.generate (V.length lvl `div` 2) (\i -> nodeHash (lvl V.! (2 * i)) (lvl V.! (2 * i + 1))))
    isPow2 n = n > 0 && popCount n == (1 :: Int)

treeHeight :: MerkleTree -> Int
treeHeight (MerkleTree lvls) = V.length lvls - 1

treeRoot :: MerkleTree -> ByteString
treeRoot (MerkleTree lvls) = V.head (V.last lvls)

treeLeaves :: MerkleTree -> [ByteString]
treeLeaves (MerkleTree lvls) = V.toList (V.head lvls)

-- | The siblings from leaf @i@ up to (not including) the root, bottom first.
authPath :: MerkleTree -> Int -> [ByteString]
authPath t@(MerkleTree lvls) i
  | i < 0 || i >= 2 ^ treeHeight t = error "authPath: leaf index out of range"
  | otherwise = [ (lvls V.! lvl) V.! ((i `div` (2 ^ lvl)) `xor` 1) | lvl <- [0 .. treeHeight t - 1] ]

-- | Recompute the root from a leaf, its index and its path.
rootFromPath :: ByteString -> Int -> [ByteString] -> ByteString
rootFromPath leaf i path = foldl step leaf (zip [0 ..] path)
  where
    step cur (lvl, sib)
      | testBit i lvl = nodeHash sib cur
      | otherwise = nodeHash cur sib

-- | A membership leaf @ℓ_C = trunc_128 H(04 ‖ R_C)@.
memberLeaf :: ByteString -> ByteString
memberLeaf rootC = truncBits lambdaBits (hashTagged TagMemberLeaf rootC)

-- | Alice's membership tree of height @h_T@ (spec §3.2): the given Charlie
-- roots become leaves @0, 1, …@ in order, and the remaining slots get random
-- dummy leaves, so the tree doesn't reveal how many witnesses exist.
-- (Order doesn't leak anything: real and dummy leaves are both
-- pseudorandom 16-byte strings.) Charlie number @c@ gets index @c@.
buildMembershipTree :: Rng -> Int -> [ByteString] -> IO MerkleTree
buildMembershipTree rng hT roots
  | length roots > 2 ^ hT = error "buildMembershipTree: more witnesses than slots"
  | otherwise = do
      dummies <- mapM (const (rng lambdaBytes)) [length roots + 1 .. 2 ^ hT]
      pure (buildTree (map memberLeaf roots ++ dummies))
