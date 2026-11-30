-- | Parameter profiles @dev@, @poc@ and @full@ (spec §3.6).
--
-- A profile fixes every size in the protocol: the RSA modulus, the signed
-- digest, and the heights of Charlie's key tree and Alice's membership tree.
-- @dev@ and @poc@ are __toy__ parameters (deliberately insecure) so that the
-- garbled circuit stays small; @full@ is for reference only.
module Prov.Profile
  ( Profile (..)
  , lambdaBits
  , lambdaBytes
  , dev
  , poc
  , full
  , allProfiles
  , profileByName
  ) where

-- | One parameter set. Field names follow the spec's symbols.
data Profile = Profile
  { profileName   :: String
  , rsaBits       :: Int  -- ^ k: RSA modulus size in bits
  , digestBits    :: Int  -- ^ n: length of the signed digest m
  , charlieHeight :: Int  -- ^ h_C: Charlie's key tree has 2^h_C one-time keys
  , memberHeight  :: Int  -- ^ h_T: Alice's membership tree has 2^h_T slots
  }
  deriving (Eq, Show)

-- | λ = 128: the size of Lamport chain values and Merkle nodes, in bits.
lambdaBits :: Int
lambdaBits = 128

-- | λ in bytes (16).
lambdaBytes :: Int
lambdaBytes = lambdaBits `div` 8

-- | Debug the whole pipeline in seconds. __Toy:__ 128-bit RSA, 32-bit digest.
dev :: Profile
dev = Profile { profileName = "dev", rsaBits = 128, digestBits = 32, charlieHeight = 4, memberHeight = 2 }

-- | The demo. __Toy:__ 512-bit RSA, 128-bit digest (collisions at 2^64).
poc :: Profile
poc = Profile { profileName = "poc", rsaBits = 512, digestBits = 128, charlieHeight = 16, memberHeight = 10 }

-- | Reference only; too large to garble in this POC.
full :: Profile
full = Profile { profileName = "full", rsaBits = 2048, digestBits = 256, charlieHeight = 20, memberHeight = 16 }

allProfiles :: [Profile]
allProfiles = [dev, poc, full]

profileByName :: String -> Maybe Profile
profileByName name = case filter ((== name) . profileName) allProfiles of
  (p : _) -> Just p
  []      -> Nothing
