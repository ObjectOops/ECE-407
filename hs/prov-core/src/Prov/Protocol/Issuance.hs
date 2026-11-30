-- | One issuance with both parties in the same process, over the in-memory
-- channel (tests, @prov attack@, the web demo). The CLI instead runs
-- 'runAlice' and 'runBob' in separate processes over TCP.
module Prov.Protocol.Issuance
  ( IssuanceOutcome (..)
  , issueInMemory
  ) where

import Control.Exception (SomeException)

import Prov.Protocol.Alice
import Prov.Protocol.Bob
import Prov.Protocol.Channel (runParties)
import Prov.Wire (Witness)

data IssuanceOutcome = IssuanceOutcome
  { outcomeAlice :: Either SomeException Integer    -- ^ the m' Alice signed, or why she stopped
  , outcomeBob   :: Either SomeException BobResult  -- ^ Bob's σ, or why he stopped
  }

issueInMemory :: AliceConfig -> AliceSteps -> BobConfig -> BobSteps -> Witness -> IO IssuanceOutcome
issueInMemory aCfg aSteps bCfg bSteps w =
  uncurry IssuanceOutcome <$> runParties (runAlice aCfg aSteps) (runBob bCfg bSteps w)
