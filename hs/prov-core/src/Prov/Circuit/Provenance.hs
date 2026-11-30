-- | The issuance circuit @C_{N,T}@ (spec §7.1).
--
-- __Public constants:__ the profile, Alice's modulus @N@ and the membership
-- root @T@. __Alice has no inputs.__ Every input bit is Bob's, in this
-- fixed order (this layout is part of the published circuit description):
--
-- @
--   field   bits      encoding
--   m       n         BE (m_1 first), as in "Prov.Sig.Lamport"
--   s_1..s_n  n·128   each 16-byte value BE: the revealed Lamport secrets
--   q_1..q_n  n·128   each BE: the public values of the unrevealed halves
--   i_C     h_C       LE (bit t selects the order at Merkle level t)
--   π_C     h_C·128   siblings bottom first, each BE
--   i_T     h_T       LE
--   π_T     h_T·128   siblings bottom first, each BE
--   r       k         LE: Bob's blinding factor
-- @
--
-- For @dev@ that is 32 + 8192 + 4 + 512 + 2 + 256 + 128 = 9 126 bits.
--
-- __Computation__ (spec §7.1 steps 1–6):
--
-- 1. @a_j = trunc_128 H(01 ‖ s_j)@; @(pk_{j,0}, pk_{j,1}) = m_j ? (q_j, a_j) : (a_j, q_j)@.
--    One 'muxN' gives @pk_{j,0}@; then @pk_{j,1} = pk_{j,0} ⊕ a_j ⊕ q_j@ for
--    free, because the pair is @{a_j, q_j}@ in some order.
-- 2. @L = trunc_128 H(02 ‖ pk_{1,0} ‖ pk_{1,1} ‖ …)@ (multi-block SHA-256).
-- 3. @R_C@ = the Merkle root from @L@, @i_C@, @π_C@ (same convention as "Prov.Sig.Merkle").
-- 4. @ℓ = trunc_128 H(04 ‖ R_C)@; @v = [root from ℓ, i_T, π_T equals T]@.
-- 5. @x = FDH_N(m)@; @y = x · r · r · r mod N@, as @r2 = r·r@, @r3 = r2·r@, @y = x·r3@.
-- 6. Output @(v, v ? y : 0)@: @k + 1@ bits, @v@ first, then @y@ LE.
module Prov.Circuit.Provenance
  ( provenanceCircuit
  , bobInputCount
  , bobInputBits
  , decodeOutput
  , fdhBits
  ) where

import Control.Monad (foldM, forM)
import Data.ByteString (ByteString)
import qualified Data.ByteString as B

import Prov.Circuit.DSL
import Prov.Circuit.Sha256
import Prov.Crypto.Hash (Tag (..))
import Prov.Profile
import Prov.Sig.Lamport (CharlieSig (..), messageBits)
import Prov.Sig.RSA (PublicKey (..))

-- | Number of Bob's input bits for a profile.
bobInputCount :: Profile -> Int
bobInputCount p = n + 2 * n * lambdaBits + hC + hC * lambdaBits + hT + hT * lambdaBits + rsaBits p
  where
    n = digestBits p
    hC = charlieHeight p
    hT = memberHeight p

-- | Bob's input bits for a witness and a blinding factor, in the layout above.
bobInputBits :: Profile -> ByteString -> CharlieSig -> Int -> [ByteString] -> Integer -> [Bool]
bobInputBits p m sig iT piT r
  | length bits /= bobInputCount p = error "bobInputBits: witness has the wrong shape for this profile"
  | otherwise = bits
  where
    bytesBits = bitsFromBytesBE
    bits =
      messageBits (digestBits p) m
        ++ concatMap bytesBits (csRevealed sig)
        ++ concatMap bytesBits (csOthers sig)
        ++ integerToBitsLE (charlieHeight p) (fromIntegral (csLeaf sig))
        ++ concatMap bytesBits (csPath sig)
        ++ integerToBitsLE (memberHeight p) (fromIntegral iT)
        ++ concatMap bytesBits piT
        ++ integerToBitsLE (rsaBits p) r

-- | Split the output bits into @(v, y)@.
decodeOutput :: [Bool] -> (Bool, Integer)
decodeOutput (v : ys) = (v, bitsLEToInteger ys)
decodeOutput [] = error "decodeOutput: no output bits"

-- | The circuit @C_{N,T}@ for Alice's public key and the membership root @T@.
provenanceCircuit :: Sha256Circuit -> Profile -> PublicKey -> ByteString -> Circuit
provenanceCircuit sha p pk t
  | pkBits pk /= rsaBits p = error "provenanceCircuit: key size does not match the profile"
  | B.length t /= lambdaBytes = error "provenanceCircuit: T must be 16 bytes"
  | otherwise = Circuit {circInputs = bobInputCount p, circOutputs = rsaBits p + 1, circBuild = build}
  where
    n = digestBits p
    k = rsaBits p
    nN = pkN pk
    lam = lambdaBits
    trunc128 :: Build w [Bit w] -> Build w [Bit w]
    trunc128 = fmap (take lam)

    build :: [Bit w] -> Build w [Bit w]
    build ins = do
      let (mB, r1) = splitAt n ins
          (sB, r2) = splitAt (n * lam) r1
          (qB, r3) = splitAt (n * lam) r2
          (iC, r4) = splitAt (charlieHeight p) r3
          (piC, r5) = splitAt (charlieHeight p * lam) r4
          (iT, r6) = splitAt (memberHeight p) r5
          (piT, rB) = splitAt (memberHeight p * lam) r6
      -- Step 1: rebuild Charlie's one-time public key.
      pairs <- forM (zip3 mB (chunks lam sB) (chunks lam qB)) $ \(mj, s, q) -> do
        a <- trunc128 (hashTaggedBits sha TagLamportPk s)
        pk0 <- muxN mj q a
        pk1 <- xorN pk0 =<< xorN a q
        pure (pk0 ++ pk1)
      -- Step 2: its leaf.
      leaf <- trunc128 (hashTaggedBits sha TagLamportLeaf (concat pairs))
      -- Step 3: Charlie's root.
      rootC <- merkleRoot leaf iC (chunks lam piC)
      -- Step 4: membership in T.
      ell <- trunc128 (hashTaggedBits sha TagMemberLeaf rootC)
      rootT <- merkleRoot ell iT (chunks lam piT)
      v <- equalConst rootT (bitsFromBytesBE t)
      -- Step 5: the blinded value.
      x <- fdhBits sha k mB
      rr <- modMul nN k rB rB
      rrr <- modMul nN k rr rB
      y <- modMul nN k x rrr
      -- Step 6: (v, v ? y : 0).
      ys <- mapM (andB v) y
      pure (v : ys)

    merkleRoot :: [Bit w] -> [Bit w] -> [[Bit w]] -> Build w [Bit w]
    merkleRoot leaf idx sibs = foldM step leaf (zip idx sibs)
      where
        step cur (b, sib) = do
          l <- muxN b sib cur -- bit set: current node is the right child
          r <- xorN l =<< xorN sib cur
          trunc128 (hashTaggedBits sha TagMerkleNode (l ++ r))

-- | @FDH_N(m)@ in the circuit (as "Prov.Sig.FDH"): the first @k − 1@ bits of
-- @H(05 ‖ m ‖ 00) ‖ H(05 ‖ m ‖ 01) ‖ …@, returned as a @k@-bit LE integer.
fdhBits :: Sha256Circuit -> Int -> [Bit w] -> Build w [Bit w]
fdhBits sha k m = do
  let blocks = (k - 1 + 255) `div` 256
  stream <- concat <$> mapM (\c -> hashTaggedBits sha TagFdh (m ++ constByte (fromIntegral c))) [0 .. blocks - 1]
  pure (zeroExtend k (reverse (take (k - 1) stream)))

chunks :: Int -> [a] -> [[a]]
chunks _ [] = []
chunks w xs = let (a, b) = splitAt w xs in a : chunks w b
