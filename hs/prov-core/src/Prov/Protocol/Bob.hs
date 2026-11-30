-- | Bob's side of issuance (spec §7.2), assembled from replaceable steps
-- (see "Prov.Protocol.Alice" for the pattern).
--
-- An honest Bob's behaviour up to opening his commitment does not depend on
-- his inputs: if the table stream is malformed he commits to random labels
-- and carries on, and he aborts only at the JKO check, which happens before
-- Alice learns anything (spec §7.2 step 4, §10.3).
module Prov.Protocol.Bob
  ( BobConfig (..)
  , BobSteps (..)
  , honestBob
  , BobResult (..)
  , runBob
  ) where

import qualified Data.ByteString as B
import Data.IORef

import Prov.Circuit.DSL (Bit (..), Circuit (..))
import Prov.Circuit.Provenance (bobInputBits)
import Prov.Crypto.Bignum (bytesToInteger)
import Prov.Crypto.Random (Rng)
import Prov.Garble.Evaluate
import Prov.Garble.Garble (Scheme)
import Prov.Garble.Labels
import Prov.OT (OTMode, otReceive)
import Prov.Profile
import Prov.Protocol.Channel
import Prov.Protocol.Commit
import Prov.Protocol.JKO
import Prov.Protocol.Messages
import Prov.Sig.Blind
import Prov.Sig.FDH (fdh)
import Prov.Sig.RSA
import Prov.Wire (Witness (..))

data BobConfig = BobConfig
  { bobProfile  :: Profile
  , bobKey      :: PublicKey   -- ^ Alice's published key
  , bobCircuit  :: Circuit     -- ^ C_{N,T}, built by Bob from the published N and T
  , bobScheme   :: Scheme
  , bobOTMode   :: OTMode
  , bobRng      :: Rng
  , bobProgress :: Progress
  }

-- | The steps a malicious Bob could replace.
data BobSteps = BobSteps
  { bobBlinding  :: Rng -> PublicKey -> IO Integer
    -- ^ step 1: the blinding factor r
  , bobInputs    :: Profile -> Witness -> Integer -> [Bool]
    -- ^ step 3: his circuit input bits, from the witness and r
  , bobOT        :: OTMode -> Rng -> Channel -> [Bool] -> IO [B.ByteString]
    -- ^ step 3: the OT receiver (honest: 'otReceive'; a cheating Bob may
    -- send inconsistent IKNP columns)
  , bobCommitted :: [Bit Label] -> [Bit Label]
    -- ^ step 4: the output labels he commits to (honest: the ones he computed)
  , bobCheck     :: JKOInput -> IO (Either String ())
    -- ^ step 5: the JKO check (a cheating Bob may skip it)
  , bobOpens     :: B.ByteString -> B.ByteString
    -- ^ step 6: the Z he opens (honest: the committed one)
  }

honestBob :: BobSteps
honestBob =
  BobSteps
    { bobBlinding = sampleBlinding
    , bobInputs = \p w r -> bobInputBits p (wMessage w) (wSig w) (wMemberIndex w) (wMemberPath w) r
    , bobOT = otReceive
    , bobCommitted = id
    , bobCheck = jkoCheck
    , bobOpens = id
    }

data BobResult = BobResult
  { bobSignature :: Integer   -- ^ σ, verified against FDH(m)
  , bobBlinded   :: Integer   -- ^ m' (what Alice saw)
  , bobFactor    :: Integer   -- ^ r
  }
  deriving (Eq, Show)

-- | Run Bob's side with Charlie's witness. Returns the unblinded, verified
-- signature. Throws 'ProtocolError' if a JKO check fails or Alice's answer
-- does not unblind to a valid signature.
runBob :: BobConfig -> BobSteps -> Witness -> Channel -> IO BobResult
runBob cfg st w ch = do
  let rng = bobRng cfg
      progress = bobProgress cfg
      pk = bobKey cfg
      circ = bobCircuit cfg
      m = wMessage w
  -- Step 1: blinding, and the m' Bob expects.
  r <- bobBlinding st rng pk
  let expected = blindValue pk (fdh (pkBits pk) m) r
      bits = bobInputs st (bobProfile cfg) w r
  -- Step 3: OT, then evaluate the tables as they arrive.
  onPhase progress PhaseOT
  (otCh, transcript) <- recording ch
  labels <- map labelFromBytes <$> bobOT st (bobOTMode cfg) rng otCh bits
  (otSent, otReceived) <- transcript
  onPhase progress PhaseTables
  received <- newIORef 0
  let source = do
        chunk <- recv ch
        modifyIORef' received (+ B.length chunk)
        readIORef received >>= onTableBytes progress
        pure chunk
  e <- evaluate (bobScheme cfg) circ labels source
  -- Step 4: commit (to random labels if the stream was malformed).
  onPhase progress PhaseCommit
  z <-
    if eWellFormed e
      then pure (bobCommitted st (eOutputs e))
      else mapM (\o -> case o of Var _ -> Var . labelFromBytes <$> rng 16; Const b -> pure (Const b)) (eOutputs e)
  let zBytes = encodeZ z
  (c, rho) <- commit rng zBytes
  send ch c
  -- Step 5: the seed arrives; run the JKO check before revealing anything.
  seed <- recv ch
  expectLength "seed" seedBytes seed
  onPhase progress PhaseCheck
  check <- bobCheck st (JKOInput (bobScheme cfg) circ seed (eTableHash e) bits labels (bobOTMode cfg) otSent otReceived z expected)
  either (\why -> protocolError ("JKO check failed, aborting before opening: " <> why)) pure check
  -- Step 6: open.
  onPhase progress PhaseOpen
  send ch (rho <> bobOpens st zBytes)
  -- Steps 7–8: unblind and verify.
  s' <- recv ch
  expectLength "s'" (modulusBytes pk) s'
  onPhase progress PhaseSign
  sigma <- either protocolError pure (unblindChecked pk m r (bytesToInteger s'))
  onPhase progress PhaseDone
  pure (BobResult sigma expected r)
