{-# LANGUAGE OverloadedStrings #-}

-- | The CLI's files: JSON reading and atomic writing, and the formats of the
-- private files that never leave a party (Alice's key, Charlie's state).
-- Cross-language formats live in "Prov.Wire" and @schemas/@.
module Files
  ( readJSON
  , writeJSON
  , AlicePrivate (..)
  , CharlieFile (..)
  , charlieKey
  , profileNamed
  ) where

import Control.Monad (unless)
import Data.Aeson
import Data.Aeson.Encode.Pretty (Config (..), Indent (Spaces), defConfig, encodePretty')
import Data.Aeson.Types (Parser)
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import qualified Data.ByteString.Lazy as BL
import System.Directory (renameFile)

import Prov.Profile
import Prov.Sig.Lamport (CharlieKey (..))
import Prov.Sig.Merkle (buildTree)
import Prov.Sig.RSA
import Prov.Wire

readJSON :: FromJSON a => FilePath -> IO a
readJSON path = do
  bytes <- B.readFile path
  either (\e -> fail (path <> ": " <> e)) pure (eitherDecodeStrict bytes)

-- | Write JSON atomically: to a temporary file, then rename it over the
-- target, so a crash never leaves a half-written file (this matters for
-- Charlie's leaf counter).
writeJSON :: ToJSON a => FilePath -> a -> IO ()
writeJSON path x = do
  let tmp = path <> ".tmp"
  BL.writeFile tmp (encodePretty' defConfig {confIndent = Spaces 2, confCompare = compare} x <> "\n")
  renameFile tmp path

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
