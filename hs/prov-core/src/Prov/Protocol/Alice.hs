-- | Alice's side of issuance (spec §7.2), assembled from replaceable steps.
--
-- 'runAlice' is the protocol; 'AliceSteps' holds the parts a malicious Alice
-- might change. 'honestAlice' is the real thing. An adversary scenario
-- ("prov-adversary") takes 'honestAlice' and overrides one field, e.g.
--
-- @
--   honestAlice { aliceGarbles = const otherCircuit }   -- garble the wrong circuit
-- @
--
-- so the honest code is reused, never copied.
module Prov.Protocol.Alice
  ( AliceConfig (..)
  , AliceSteps (..)
  , honestAlice
  , runAlice
  ) where

import Control.Monad (unless)
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import Data.IORef

import Prov.Circuit.DSL (Circuit (..))
import Prov.Circuit.Provenance (decodeOutput)
import Prov.Crypto.Bignum (integerToBytes)
import Prov.Crypto.Random (Rng)
import Prov.Garble.Garble
import Prov.Garble.Labels
import Prov.OT (OTMode, otSend)
import Prov.Protocol.Channel
import Prov.Protocol.Commit
import Prov.Protocol.JKO (honestOTPairs, otRandomness)
import Prov.Protocol.Messages
import Prov.Sig.Blind (signBlinded)
import Prov.Sig.RSA

-- | What Alice is configured with.
data AliceConfig = AliceConfig
  { aliceKey      :: PrivateKey
  , aliceCircuit  :: Circuit     -- ^ the published C_{N,T}
  , aliceScheme   :: Scheme
  , aliceOTMode   :: OTMode
  , aliceRng      :: Rng
  , aliceProgress :: Progress
  }

-- | The steps a malicious Alice could replace.
data AliceSteps = AliceSteps
  { aliceSeed     :: Rng -> IO ByteString
    -- ^ step 2: a fresh garbling seed
  , aliceGarbles  :: Circuit -> Circuit
    -- ^ step 2: which circuit she actually garbles (honest: the published one)
  , aliceOTRng    :: ByteString -> IO Rng
    -- ^ step 3: her OT randomness (honest: derived from the seed, see "Prov.Protocol.JKO")
  , aliceOTPairs  :: Label -> [Label] -> [(ByteString, ByteString)]
    -- ^ step 3: the OT message pairs, from Δ and the input 0-labels
  , aliceReveal   :: ByteString -> ByteString
    -- ^ step 5: the seed she reveals (honest: the real one)
  , aliceSign     :: PrivateKey -> Integer -> Integer
    -- ^ step 7: her answer s' to m'
  }

honestAlice :: AliceSteps
honestAlice =
  AliceSteps
    { aliceSeed = \rng -> rng seedBytes
    , aliceGarbles = id
    , aliceOTRng = otRandomness
    , aliceOTPairs = honestOTPairs
    , aliceReveal = id
    , aliceSign = signBlinded
    }

-- | Run Alice's side. Returns the blinded value @m'@ she signed. Throws
-- 'ProtocolError' if Bob's opening fails or shows @v = 0@.
runAlice :: AliceConfig -> AliceSteps -> Channel -> IO Integer
runAlice cfg st ch = do
  let rng = aliceRng cfg
      progress = aliceProgress cfg
      circ = aliceGarbles st (aliceCircuit cfg)
      pk = skPublic (aliceKey cfg)
  -- Step 2 (seed) and 3 (OT): the input labels are a function of the seed.
  seed <- aliceSeed st rng
  onPhase progress PhaseOT
  otRng <- aliceOTRng st seed
  otSend (aliceOTMode cfg) otRng ch (aliceOTPairs st (deltaOf seed) (inputLabels seed (circInputs circ)))
  -- Step 3: stream the tables, then an empty message to end the stream.
  onPhase progress PhaseTables
  sent <- newIORef 0
  g <- garble (aliceScheme cfg) seed circ $ \chunk -> do
    send ch chunk
    modifyIORef' sent (+ B.length chunk)
    readIORef sent >>= onTableBytes progress
  send ch B.empty
  -- Step 4: Bob's closed commitment.
  onPhase progress PhaseCommit
  c <- recv ch
  expectLength "commitment" commitmentBytes c
  -- Step 5: reveal the seed.
  onPhase progress PhaseCheck
  send ch (aliceReveal st seed)
  -- Step 6: Bob opens; check the commitment and decode Z.
  opening <- recv ch
  onPhase progress PhaseOpen
  let (rho, zBytes) = B.splitAt openingNonceBytes opening
  unless (verifyOpening c rho zBytes) $ protocolError "Bob's opening does not match his commitment"
  z <- maybe (protocolError "Bob's output labels have the wrong length") pure (decodeZ (gOutputs g) zBytes)
  bits <- maybe (protocolError "Bob's output labels are not valid labels of this garbling") pure (decodeOutputs (gDelta g) (gOutputs g) z)
  let (v, m') = decodeOutput bits
  unless v $ protocolError "v = 0: Bob has no valid witness signature, so Alice refuses to sign"
  -- Step 7: sign.
  onPhase progress PhaseSign
  send ch (integerToBytes (modulusBytes pk) (aliceSign st (aliceKey cfg) m' `mod` pkN pk))
  onPhase progress PhaseDone
  pure m'
