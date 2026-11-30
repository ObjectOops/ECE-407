-- | The commitment of the JKO step (spec §3.4, §7.2 steps 4 and 6, §10.3):
-- @Com(x; ρ) = H(08 ‖ ρ ‖ x)@ with a random 256-bit @ρ@.
--
-- /Hiding/: without @ρ@ the hash reveals nothing about @x@ (in the
-- random-oracle model), so Alice learns nothing from Bob's commitment, not
-- even whether his evaluation succeeded. /Binding/: opening to a different
-- @x'@ would need a SHA-256 collision, so once Bob has committed he cannot
-- change his output labels after learning the seed.
module Prov.Protocol.Commit
  ( commitmentBytes
  , openingNonceBytes
  , commitWith
  , commit
  , verifyOpening
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as B

import Prov.Crypto.Hash (Tag (TagCommit), hashTaggedParts)
import Prov.Crypto.Random (Rng)

commitmentBytes, openingNonceBytes :: Int
commitmentBytes = 32
openingNonceBytes = 32

-- | @Com(x; ρ)@.
commitWith :: ByteString -> ByteString -> ByteString
commitWith rho x = hashTaggedParts TagCommit [rho, x]

-- | Commit to @x@ with a fresh @ρ@: returns @(c, ρ)@.
commit :: Rng -> ByteString -> IO (ByteString, ByteString)
commit rng x = do
  rho <- rng openingNonceBytes
  pure (commitWith rho x, rho)

verifyOpening :: ByteString -> ByteString -> ByteString -> Bool
verifyOpening c rho x = B.length rho == openingNonceBytes && commitWith rho x == c
