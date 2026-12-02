{-# LANGUAGE OverloadedStrings #-}

-- | The CLI's files: JSON reading and atomic writing. The formats of the
-- private files (Alice's key, Charlie's state) are in "Prov.Wire", next to
-- the cross-language ones, because the web demo accepts them too.
module Files
  ( readJSON
  , writeJSON
  , AlicePrivate (..)
  , CharlieFile (..)
  , charlieKey
  , profileNamed
  ) where

import Data.Aeson
import Data.Aeson.Encode.Pretty (Config (..), Indent (Spaces), defConfig, encodePretty')
import qualified Data.ByteString as B
import qualified Data.ByteString.Lazy as BL
import System.Directory (renameFile)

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
