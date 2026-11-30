-- | Charlie, the witness (spec §5): computes @m@ from @h_I@ and @f@ and
-- Lamport-signs it with the next unused leaf.
--
-- The leaf counter is explicit state: 'witness' returns the new state, and
-- the caller must persist it /before/ handing out the signature (reusing a
-- leaf enables forgeries, spec §13.3).
module Prov.Protocol.Charlie
  ( CharlieState (..)
  , newCharlieState
  , witness
  ) where

import Data.ByteString (ByteString)

import Prov.Crypto.Hash (messageDigest)
import Prov.Profile
import Prov.Sig.Lamport
import Prov.Wire (Witness (..))

data CharlieState = CharlieState
  { chKey      :: CharlieKey
  , chNextLeaf :: Int
  , chMemberIndex :: Int           -- ^ @i_T@, from Alice
  , chMemberPath  :: [ByteString]  -- ^ @π_T@, from Alice
  }

newCharlieState :: CharlieKey -> Int -> [ByteString] -> CharlieState
newCharlieState key = CharlieState key 0

-- | Witness an image given its @h_I@ and @f@ (which Charlie computes himself
-- from the pixels). Fails once all @2^h_C@ leaves are used.
witness :: CharlieState -> ByteString -> ByteString -> Either String (Witness, CharlieState)
witness st hI f
  | leaf >= 2 ^ charlieHeight p = Left "Charlie's key tree is exhausted; generate a new tree and register its root"
  | otherwise =
      Right
        ( Witness (profileName p) hI f m (charlieSign (chKey st) leaf m) (chMemberIndex st) (chMemberPath st)
        , st {chNextLeaf = leaf + 1}
        )
  where
    p = ckProfile (chKey st)
    leaf = chNextLeaf st
    m = messageDigest (digestBits p) hI f
