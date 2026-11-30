-- | The issuance messages, their encodings, and progress reporting (spec §7.2).
--
-- Every message is one 'Prov.Protocol.Channel.send'. The order fixes the
-- meaning, and every fixed-size message is length-checked on receipt:
--
-- @
--   step  direction      message                                  size
--   3     Alice ↔ Bob    OT ("Prov.OT"): Bob's input labels        (several messages)
--   3     Alice → Bob    garbled tables, in chunks                 ≤ 64 KiB each
--   3     Alice → Bob    end of tables                             0 bytes
--   4     Bob → Alice    c = Com(Z; ρ)                              32
--   5     Alice → Bob    the seed                                   32
--   6     Bob → Alice    ρ ‖ Z                                      32 + 16·(k + 1)
--   7     Alice → Bob    s' = m'^d mod N                            ⌈k/8⌉
-- @
--
-- @Z@ is the concatenation of Bob's output labels (16 bytes each, in output
-- order). Both parties agree beforehand on the profile, the published
-- circuit, the garbling scheme and the OT mode (they are configuration, not
-- negotiated).
module Prov.Protocol.Messages
  ( seedBytes
  , encodeZ
  , decodeZ
    -- * Progress
  , Phase (..)
  , Progress (..)
  , noProgress
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as B

import Prov.Circuit.DSL (Bit (..))
import Prov.Garble.Labels

-- | Alice's garbling seed.
seedBytes :: Int
seedBytes = 32

-- | Encode output labels. Outputs that are public constants carry no label.
encodeZ :: [Bit Label] -> ByteString
encodeZ outs = B.concat [labelBytes l | Var l <- outs]

-- | Decode @Z@ against a template of the same shape (the outputs of the
-- garbling or of the evaluation): one label per 'Var', constants kept.
decodeZ :: [Bit a] -> ByteString -> Maybe [Bit Label]
decodeZ template bs
  | B.length bs /= 16 * length [() | Var _ <- template] = Nothing
  | otherwise = Just (go template bs)
  where
    go (Const b : ts) rest = Const b : go ts rest
    go (Var _ : ts) rest = Var (labelFromBytes rest) : go ts (B.drop 16 rest)
    go [] _ = []

-- | The phases of an issuance, for progress displays (the CLI and the web demo).
data Phase
  = PhaseOT        -- ^ step 3: oblivious transfer of Bob's input labels
  | PhaseTables    -- ^ step 3–4: garbling / evaluating
  | PhaseCommit    -- ^ step 4
  | PhaseCheck     -- ^ step 5: Bob re-garbles from the seed (JKO)
  | PhaseOpen      -- ^ step 6
  | PhaseSign      -- ^ step 7–8
  | PhaseDone
  deriving (Eq, Show, Enum, Bounded)

-- | Callbacks for progress. 'onTableBytes' reports the running number of
-- table bytes sent (Alice) or received (Bob); the total is
-- @AND gates × bytes per AND@ of the published circuit.
data Progress = Progress
  { onPhase      :: Phase -> IO ()
  , onTableBytes :: Int -> IO ()
  }

noProgress :: Progress
noProgress = Progress (\_ -> pure ()) (\_ -> pure ())
