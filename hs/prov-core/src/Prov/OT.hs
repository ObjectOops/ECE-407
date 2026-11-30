-- | Oblivious transfer for Bob's input labels, with the choice between plain
-- Chou-Orlandi and IKNP extension (spec §3.4, §13.2).
--
-- 'BaseOT' runs one Chou-Orlandi OT per input bit (about 4 exponentiations
-- each: fine natively for @dev@, too slow in the browser). 'Extension' runs
-- 128 Chou-Orlandi OTs and extends them with IKNP and the KOS check; it is
-- required for the web demo and optional (a flag) on the CLI.
module Prov.OT
  ( OTMode (..)
  , otSend
  , otReceive
  , otMessageBytes
  ) where

import Data.ByteString (ByteString)

import Prov.Crypto.Random (Rng)
import Prov.OT.ChouOrlandi (coReceive, coSend, otMessageBytes)
import Prov.OT.Group (otGroup)
import Prov.OT.IKNP (iknpReceive, iknpSend)
import Prov.Protocol.Channel (Channel)

data OTMode = BaseOT | Extension
  deriving (Eq, Show, Enum, Bounded)

-- | Sender (Alice): offer one pair of 16-byte messages per OT.
otSend :: OTMode -> Rng -> Channel -> [(ByteString, ByteString)] -> IO ()
otSend BaseOT = coSend otGroup
otSend Extension = iknpSend otGroup

-- | Receiver (Bob): obtain the chosen message of each pair.
otReceive :: OTMode -> Rng -> Channel -> [Bool] -> IO [ByteString]
otReceive BaseOT = coReceive otGroup
otReceive Extension = iknpReceive otGroup
