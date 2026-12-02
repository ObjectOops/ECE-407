{-# LANGUAGE OverloadedStrings #-}
{-# OPTIONS_GHC -Wno-orphans #-}

-- | JSON encodings of the values that cross a language boundary (see
-- @schemas/@ at the repository root, and implementation notes §3).
--
-- Conventions, shared with Python and JavaScript:
--
-- * Byte strings are lowercase hex ('Hex').
-- * Integers modulo @N@ (signatures, blinded values) are big-endian hex of
--   exactly @⌈k/8⌉@ bytes ('hexInteger').
-- * Object keys are snake_case.
--
-- The 'ToJSON' / 'FromJSON' instances for types from other modules live
-- here on purpose (so-called orphan instances), to keep every encoding in
-- one place.
module Prov.Wire
  ( Hex (..)
  , hexEncode
  , hexDecode
  , hexInteger
  , parseHexInteger
    -- * Records defined by the wire format
  , Witness (..)
  , MembershipPublic (..)
  , membershipPublic
  , Sidecar (..)
  , sidecarSinglePass
  , sidecarTwoPass
  , AlicePublic (..)
  , IssuedSignature (..)
    -- * Private formats (a party's own key files; also pasted into the web demo)
  , AlicePrivate (..)
  , CharlieFile (..)
  , charlieKey
  , profileNamed
  ) where

import Control.Monad (unless)

import Data.Aeson
import Data.Aeson.Types (Parser)
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import qualified Data.ByteString.Base16 as B16
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE

import Prov.Crypto.Bignum (bytesToInteger, integerToBytes)
import Prov.Profile
import Prov.Sig.Lamport (CharlieKey (..), CharlieSig (..))
import Prov.Sig.Merkle (MerkleTree, buildTree, treeHeight, treeLeaves, treeRoot)
import Prov.Sig.RSA (PrivateKey (..), PublicKey (..), modulusBytes)

-- | A byte string that is written as lowercase hex in JSON.
newtype Hex = Hex {unHex :: ByteString}
  deriving (Eq, Show)

hexEncode :: ByteString -> T.Text
hexEncode = TE.decodeLatin1 . B16.encode

hexDecode :: T.Text -> Either String ByteString
hexDecode t = B16.decode (TE.encodeUtf8 (T.toLower t))

instance ToJSON Hex where
  toJSON (Hex b) = String (hexEncode b)

instance FromJSON Hex where
  parseJSON = withText "hex string" (either fail (pure . Hex) . hexDecode)

-- | An integer as fixed-width big-endian hex.
hexInteger :: Int -> Integer -> Value
hexInteger len = toJSON . Hex . integerToBytes len

parseHexInteger :: Value -> Parser Integer
parseHexInteger v = bytesToInteger . unHex <$> parseJSON v

-- | @{"k": 128, "n": "<k/8 bytes>", "e": 3}@
instance ToJSON PublicKey where
  toJSON (PublicKey n e k) = object ["k" .= k, "n" .= hexInteger ((k + 7) `div` 8) n, "e" .= e]

instance FromJSON PublicKey where
  parseJSON = withObject "PublicKey" $ \o -> do
    k <- o .: "k"
    n <- o .: "n" >>= parseHexInteger
    e <- o .: "e"
    pure (PublicKey n e k)

-- | @σ_C@: @{"leaf", "revealed", "others", "path"}@.
instance ToJSON CharlieSig where
  toJSON (CharlieSig i revealed others path) =
    object ["leaf" .= i, "revealed" .= map Hex revealed, "others" .= map Hex others, "path" .= map Hex path]

instance FromJSON CharlieSig where
  parseJSON = withObject "CharlieSig" $ \o ->
    CharlieSig
      <$> o .: "leaf"
      <*> (map unHex <$> o .: "revealed")
      <*> (map unHex <$> o .: "others")
      <*> (map unHex <$> o .: "path")

-- | What Charlie hands Bob after witnessing (spec §5 step 3):
-- @(h_I, f, m, σ_C, i_T, π_T)@.
data Witness = Witness
  { wProfile     :: String
  , wImageHash   :: ByteString   -- ^ @h_I@, 32 bytes
  , wFingerprint :: ByteString   -- ^ @f@, 8 bytes
  , wMessage     :: ByteString   -- ^ @m@, @n/8@ bytes
  , wSig         :: CharlieSig   -- ^ @σ_C@
  , wMemberIndex :: Int          -- ^ @i_T@
  , wMemberPath  :: [ByteString] -- ^ @π_T@
  }
  deriving (Eq, Show)

instance ToJSON Witness where
  toJSON w =
    object
      [ "profile" .= wProfile w
      , "h_i" .= Hex (wImageHash w)
      , "f" .= Hex (wFingerprint w)
      , "m" .= Hex (wMessage w)
      , "sigma_c" .= wSig w
      , "member_index" .= wMemberIndex w
      , "member_path" .= map Hex (wMemberPath w)
      ]

instance FromJSON Witness where
  parseJSON = withObject "Witness" $ \o ->
    Witness
      <$> o .: "profile"
      <*> (unHex <$> o .: "h_i")
      <*> (unHex <$> o .: "f")
      <*> (unHex <$> o .: "m")
      <*> o .: "sigma_c"
      <*> o .: "member_index"
      <*> (map unHex <$> o .: "member_path")

-- | Alice's published membership tree for one epoch (spec §3.2). The whole
-- tree is public: its leaves are pseudorandom and identify nobody.
data MembershipPublic = MembershipPublic
  { mpEpoch  :: Int
  , mpHeight :: Int
  , mpRoot   :: ByteString   -- ^ @T@
  , mpLeaves :: [ByteString]
  }
  deriving (Eq, Show)

membershipPublic :: Int -> MerkleTree -> MembershipPublic
membershipPublic epoch t = MembershipPublic epoch (treeHeight t) (treeRoot t) (treeLeaves t)

instance ToJSON MembershipPublic where
  toJSON m =
    object ["epoch" .= mpEpoch m, "height" .= mpHeight m, "root" .= Hex (mpRoot m), "leaves" .= map Hex (mpLeaves m)]

instance FromJSON MembershipPublic where
  parseJSON = withObject "MembershipPublic" $ \o ->
    MembershipPublic
      <$> o .: "epoch"
      <*> o .: "height"
      <*> (unHex <$> o .: "root")
      <*> (map unHex <$> o .: "leaves")

-- | The sidecar @S = {ver, f, σ}@ (spec §8). @σ@ is stored as
-- @⌈k/8⌉@-byte big-endian hex, so its length tells the profile's @k@.
data Sidecar = Sidecar
  { scVersion     :: Int         -- ^ 'sidecarSinglePass' or 'sidecarTwoPass'
  , scFingerprint :: ByteString  -- ^ @f@, 8 bytes
  , scSignature   :: ByteString  -- ^ @σ@, @⌈k/8⌉@ bytes
  }
  deriving (Eq, Show)

-- | @ver@ values (spec §8.2: "the ver byte records which option was used").
sidecarSinglePass, sidecarTwoPass :: Int
sidecarSinglePass = 1
sidecarTwoPass = 2

instance ToJSON Sidecar where
  toJSON s = object ["ver" .= scVersion s, "f" .= Hex (scFingerprint s), "sigma" .= Hex (scSignature s)]

instance FromJSON Sidecar where
  parseJSON = withObject "Sidecar" $ \o -> do
    v <- o .: "ver"
    f <- unHex <$> o .: "f"
    s <- unHex <$> o .: "sigma"
    if B.length f /= 8 then fail "sidecar: f must be 8 bytes" else pure (Sidecar v f s)

-- | Alice's published key file: the profile and @(N, e)@ (spec §4 step 1).
-- Verifiers need the profile to know @n@, the digest length.
data AlicePublic = AlicePublic
  { apProfile :: String
  , apKey     :: PublicKey
  }
  deriving (Eq, Show)

instance ToJSON AlicePublic where
  toJSON a = object ["profile" .= apProfile a, "public_key" .= apKey a]

instance FromJSON AlicePublic where
  parseJSON = withObject "AlicePublic" $ \o -> AlicePublic <$> o .: "profile" <*> o .: "public_key"

-- | The result of an issuance, as @prov bob-issue@ writes it: the message
-- and Alice's unblinded signature @σ@ (big-endian, @⌈k/8⌉@ bytes).
data IssuedSignature = IssuedSignature
  { isProfile :: String
  , isMessage :: ByteString
  , isSigma   :: ByteString
  }
  deriving (Eq, Show)

instance ToJSON IssuedSignature where
  toJSON s = object ["profile" .= isProfile s, "m" .= Hex (isMessage s), "sigma" .= Hex (isSigma s)]

instance FromJSON IssuedSignature where
  parseJSON = withObject "IssuedSignature" $ \o ->
    IssuedSignature <$> o .: "profile" <*> (unHex <$> o .: "m") <*> (unHex <$> o .: "sigma")

-- Private formats -------------------------------------------------------------------
--
-- These never cross a network: they are a party's own files (written by the
-- CLI), and the web demo accepts the same JSON when keys are pasted in.

profileNamed :: String -> Parser Profile
profileNamed name = maybe (fail ("unknown profile " <> show name)) pure (profileByName name)

-- | Alice's private key file (never published).
data AlicePrivate = AlicePrivate Profile PrivateKey

instance ToJSON AlicePrivate where
  toJSON (AlicePrivate p sk) =
    object
      [ "profile" .= profileName p
      , "public_key" .= skPublic sk
      , "p" .= hexInteger len (skP sk)
      , "q" .= hexInteger len (skQ sk)
      , "d" .= hexInteger len (skD sk)
      ]
    where
      len = modulusBytes (skPublic sk)

instance FromJSON AlicePrivate where
  parseJSON = withObject "AlicePrivate" $ \o -> do
    p <- o .: "profile" >>= profileNamed
    pk <- o .: "public_key"
    sk <- PrivateKey pk <$> (o .: "p" >>= parseHexInteger) <*> (o .: "q" >>= parseHexInteger) <*> (o .: "d" >>= parseHexInteger)
    unless (skP sk * skQ sk == pkN pk && pkBits pk == rsaBits p) $ fail "inconsistent private key"
    pure (AlicePrivate p sk)

-- | Charlie's private state: his seed, the leaves of his key tree (so the
-- tree need not be recomputed, which takes tens of seconds for @poc@), and
-- the next unused leaf.
data CharlieFile = CharlieFile
  { cfProfile  :: Profile
  , cfSeed     :: ByteString
  , cfNextLeaf :: Int
  , cfLeaves   :: [ByteString]
  }

instance ToJSON CharlieFile where
  toJSON c =
    object
      [ "profile" .= profileName (cfProfile c)
      , "seed" .= Hex (cfSeed c)
      , "next_leaf" .= cfNextLeaf c
      , "leaves" .= map Hex (cfLeaves c)
      ]

instance FromJSON CharlieFile where
  parseJSON = withObject "CharlieFile" $ \o ->
    CharlieFile
      <$> (o .: "profile" >>= profileNamed)
      <*> (unHex <$> o .: "seed")
      <*> o .: "next_leaf"
      <*> (map unHex <$> o .: "leaves")

charlieKey :: CharlieFile -> CharlieKey
charlieKey c = CharlieKey (cfProfile c) (cfSeed c) (buildTree (cfLeaves c))
