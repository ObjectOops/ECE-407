-- | SHA-256 with domain-separation tags, truncation, and HMAC (spec §3).
-- Backed by @cryptohash-sha256@, which builds for wasm.
--
-- Every hash in the protocol is @H(t ‖ x)@ for a one-byte tag @t@ (the spec §3
-- tag table), so that a hash computed in one context can never be replayed as
-- a hash from another. Callers name the context with a 'Tag'; they never write
-- tag bytes by hand.
--
-- __Bit order.__ "The first ℓ bits" of a byte string means most significant
-- bit first, starting with the first byte. 'truncBits' follows this
-- convention everywhere (it is also how Python reads @hashlib@ digests).
module Prov.Crypto.Hash
  ( -- * Tags
    Tag (..)
  , tagByte
    -- * Hashing
  , sha256
  , hashTagged
  , hashTaggedParts
  , truncBits
  , hmacSha256
    -- * Incremental hashing (for streams)
  , HashCtx
  , hashInit
  , hashUpdate
  , hashFinal
    -- * Spec §3.5 digests
  , imageHash
  , messageDigest
  ) where

import qualified Crypto.Hash.SHA256 as SHA
import Data.Bits (shiftL, (.&.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import Data.Word (Word8)

-- | The spec §3 domain tags.
data Tag
  = TagLamportSk     -- ^ @0x00@ Lamport secret-key derivation (PRF)
  | TagLamportPk     -- ^ @0x01@ Lamport public value
  | TagLamportLeaf   -- ^ @0x02@ Lamport leaf (hash of a one-time public key)
  | TagMerkleNode    -- ^ @0x03@ Merkle internal node
  | TagMemberLeaf    -- ^ @0x04@ membership leaf (wraps a Charlie root)
  | TagFdh           -- ^ @0x05@ FDH expansion
  | TagMessage       -- ^ @0x06@ message digest m
  | TagImage         -- ^ @0x07@ canonical image hash h_I
  | TagCommit        -- ^ @0x08@ commitment (JKO step)
  | TagPrg           -- ^ @0x09@ PRG seed expansion
  | TagGarble        -- ^ @0x0A@ garbling hash
  | TagOT            -- ^ @0x0B@ OT key derivation and IKNP hash
  deriving (Eq, Show, Enum, Bounded)

tagByte :: Tag -> Word8
tagByte = fromIntegral . fromEnum

-- | Plain SHA-256 (32 bytes).
sha256 :: ByteString -> ByteString
sha256 = SHA.hash

-- | @H(t ‖ x)@, 32 bytes.
hashTagged :: Tag -> ByteString -> ByteString
hashTagged t x = hashTaggedParts t [x]

-- | @H(t ‖ x1 ‖ x2 ‖ …)@ without building the concatenation.
hashTaggedParts :: Tag -> [ByteString] -> ByteString
hashTaggedParts t xs = SHA.finalize (SHA.updates SHA.init (B.singleton (tagByte t) : xs))

-- | @trunc_ℓ@: the first @ℓ@ bits, most significant bit first. The result has
-- @⌈ℓ/8⌉@ bytes; if @ℓ@ is not a multiple of 8, the unused low bits of the
-- last byte are zero.
truncBits :: Int -> ByteString -> ByteString
truncBits l y
  | l < 0 || l > 8 * B.length y = error ("truncBits: cannot take " <> show l <> " bits")
  | r == 0 = B.take q y
  | otherwise = B.snoc (B.take q y) (B.index y q .&. mask)
  where
    (q, r) = l `divMod` 8
    mask = 0xFF `shiftL` (8 - r) :: Word8

-- | HMAC-SHA-256 (RFC 2104) with the given key.
hmacSha256 :: ByteString -> ByteString -> ByteString
hmacSha256 = SHA.hmac

-- | Incremental SHA-256 state, for hashing a stream chunk by chunk.
newtype HashCtx = HashCtx SHA.Ctx

-- | Start @H(t ‖ …)@.
hashInit :: Tag -> HashCtx
hashInit t = HashCtx (SHA.update SHA.init (B.singleton (tagByte t)))

hashUpdate :: HashCtx -> ByteString -> HashCtx
hashUpdate (HashCtx c) x = HashCtx (SHA.update c x)

hashFinal :: HashCtx -> ByteString
hashFinal (HashCtx c) = SHA.finalize c

-- | @h_I = H(07 ‖ canonical pixels)@ (spec §3.5). The canonical pixel
-- encoding is produced by Python (@provimg.canon@); this function exists so
-- that test vectors can check both sides agree.
imageHash :: ByteString -> ByteString
imageHash = hashTagged TagImage

-- | @m = trunc_n H(06 ‖ h_I ‖ f)@ (spec §3.5), where @h_I@ is 32 bytes and
-- @f@ is the 8-byte (64-bit, big-endian) pHash.
messageDigest :: Int -> ByteString -> ByteString -> ByteString
messageDigest n hI f
  | B.length hI /= 32 = error "messageDigest: h_I must be 32 bytes"
  | B.length f /= 8 = error "messageDigest: f must be 8 bytes"
  | otherwise = truncBits n (hashTaggedParts TagMessage [hI, f])
