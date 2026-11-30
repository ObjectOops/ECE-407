-- | Bob's JKO check (spec §7.2 step 5, §7.3): after Alice reveals her seed,
-- Bob regenerates the garbling of the /published/ circuit and checks that
--
-- (a) the tables are byte-identical to those he received (compared by the
--     hash of the table stream),
-- (b) Alice's side of every OT was honest. Alice draws all her OT
--     randomness from 'otRandomness' of the seed, so Bob replays her side of
--     the OT from the seed, the regenerated labels and the messages he sent
--     himself, and requires every message she sent to match byte for byte.
--     This checks /both/ labels offered in each OT, not only the one Bob
--     received. Checking only the received label would leak: an Alice who
--     corrupts the 1-label of one wire would learn Bob's bit there from
--     whether he aborts (a selective-failure attack). He also checks that the
--     labels he received are the regenerated ones for his bits; and
-- (c) his output labels @Z@ decode to @(1, m')@ with the @m'@ he expects.
--
-- Only then does he open his commitment. Because Alice has no inputs to the
-- circuit, revealing the seed costs her nothing, and a cheating Alice is
-- caught before she learns anything (Jawurek-Kerschbaum-Orlandi, CCS 2013).
module Prov.Protocol.JKO
  ( JKOInput (..)
  , jkoCheck
  , otRandomness
  , honestOTPairs
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC

import Prov.Circuit.DSL (Bit, Circuit)
import Prov.Circuit.Provenance (decodeOutput)
import Prov.Crypto.Hash (Tag (TagPrg), hashTaggedParts)
import Prov.Crypto.Random (Rng, seededRng)
import Prov.Garble.Garble
import Prov.Garble.Labels
import Prov.OT (OTMode, otSend)
import Prov.Protocol.Channel (replayAgainst)

-- | Alice's OT randomness: the PRG stream of @H(09 ‖ "prov: OT randomness" ‖ seed)@.
-- A separate stream from the garbling labels; revealed together with them.
otRandomness :: ByteString -> IO Rng
otRandomness seed = seededRng (hashTaggedParts TagPrg [BC.pack "prov: OT randomness", seed])

-- | The honest OT message pairs @(W⁰, W⁰ ⊕ Δ)@ for the input 0-labels.
honestOTPairs :: Label -> [Label] -> [(ByteString, ByteString)]
honestOTPairs delta zeros = [(labelBytes w0, labelBytes (xorL w0 delta)) | w0 <- zeros]

-- | Everything Bob has when the seed arrives.
data JKOInput = JKOInput
  { jkoScheme        :: Scheme
  , jkoCircuit       :: Circuit      -- ^ the published C_{N,T}, built by Bob himself
  , jkoSeed          :: ByteString   -- ^ as revealed by Alice
  , jkoTableHash     :: ByteString   -- ^ hash of the tables as received
  , jkoInputBits     :: [Bool]       -- ^ Bob's input bits
  , jkoInputLabels   :: [Label]      -- ^ the labels Bob received by OT
  , jkoOTMode        :: OTMode
  , jkoOTSent        :: [ByteString] -- ^ the OT messages Bob sent, in order
  , jkoOTReceived    :: [ByteString] -- ^ the OT messages Bob received, in order
  , jkoOutputLabels  :: [Bit Label]  -- ^ Z, as committed
  , jkoExpected      :: Integer      -- ^ m' = FDH(m) r^3 mod N, computed by Bob
  }

-- | Run checks (a)–(c). 'Left' names the first check that failed.
jkoCheck :: JKOInput -> IO (Either String ())
jkoCheck j = do
  g <- garble (jkoScheme j) (jkoSeed j) (jkoCircuit j) (\_ -> pure ())
  let expectedLabels = zipWith (\w0 b -> if b then xorL w0 (gDelta g) else w0) (gInputs g) (jkoInputBits j)
  otRng <- otRandomness (jkoSeed j)
  otHonest <-
    if gTableHash g /= jkoTableHash j
      then pure False -- (a) fails anyway; skip the replay
      else replayAgainst (jkoOTSent j) (jkoOTReceived j) (\ch -> otSend (jkoOTMode j) otRng ch (honestOTPairs (gDelta g) (gInputs g)))
  pure $
    if gTableHash g /= jkoTableHash j
      then Left "(a) the garbled tables differ from the published circuit garbled with the revealed seed"
      else
        if not otHonest
          then Left "(b) Alice's OT messages differ from an honest OT replayed from the revealed seed"
          else if expectedLabels /= jkoInputLabels j
            then Left "(b) an OT label differs from the regenerated label for my input bit"
            else case decodeOutputs (gDelta g) (gOutputs g) (jkoOutputLabels j) of
            Nothing -> Left "(c) my output labels do not decode"
            Just bits
              | decodeOutput bits == (True, jkoExpected j) -> Right ()
              | otherwise -> Left "(c) the output is not (1, m')"
