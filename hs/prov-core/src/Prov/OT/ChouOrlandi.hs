-- | Chou-Orlandi "simplest" oblivious transfer over a Schnorr group (spec §3.4, §13.2).
--
-- 1-out-of-2 OT of 16-byte messages (garbled-circuit labels), batched: one
-- sender message @A@ serves all @n@ transfers.
--
-- @
--   Sender (has m⁰ᵢ, m¹ᵢ)                     Receiver (has choice cᵢ)
--   a ← Z_q,  A = gᵃ          ──── A ────▶
--                                               bᵢ ← Z_q
--                                               Bᵢ = gᵇⁱ        if cᵢ = 0
--                                               Bᵢ = A · gᵇⁱ    if cᵢ = 1
--                             ◀── B₁…Bₙ ──
--   k⁰ᵢ = KDF(i, A, Bᵢ, Bᵢᵃ)                    kᵢ = KDF(i, A, Bᵢ, Aᵇⁱ)
--   k¹ᵢ = KDF(i, A, Bᵢ, (Bᵢ/A)ᵃ)
--   eʲᵢ = mʲᵢ ⊕ kʲᵢ           ── e⁰ᵢ, e¹ᵢ ──▶      m^cᵢ = e^cᵢ ⊕ kᵢ
-- @
--
-- __Why it works.__ If @cᵢ = 0@ then @Bᵢᵃ = gᵃᵇ = Aᵇ@, so @k⁰ᵢ = kᵢ@; if
-- @cᵢ = 1@ then @(Bᵢ/A)ᵃ = gᵃᵇ = Aᵇ@, so @k¹ᵢ = kᵢ@. The other key needs
-- @gᵃᵇ · A^∓a@, i.e. solving a Diffie-Hellman problem.
--
-- __Receiver privacy against a malicious sender__ (what Bob needs, spec §2.1
-- G2): @Bᵢ@ is a uniformly random group element whatever @cᵢ@ is, so the
-- sender learns nothing about the choice bits however it picks @A@. The
-- receiver still checks that @A@ is a valid subgroup element.
--
-- @KDF(i, A, B, K) = trunc_128 H(0B ‖ 01 ‖ u32be(i) ‖ A ‖ B ‖ K)@ with
-- group elements as 256-byte big-endian values (tag @0x0B@, spec §3; the
-- byte @01@ separates this use from IKNP's).
--
-- Cost: the receiver does 2 exponentiations per OT, the sender 2 (one of
-- them the subgroup check on @Bᵢ@). That is why IKNP extension is needed for
-- thousands of OTs in the browser.
module Prov.OT.ChouOrlandi
  ( otMessageBytes
    -- * Steps
  , SenderState
  , senderStart
  , ReceiverState
  , receiverChoose
  , senderTransfer
  , receiverFinish
    -- * Drivers over a channel
  , coSend
  , coReceive
  ) where

import Control.Monad (forM, unless, when, zipWithM)
import Data.Bits (shiftR, xor)
import Data.ByteString (ByteString)
import qualified Data.ByteString as B

import Prov.Crypto.Bignum (powMod, recipMod)
import Prov.Crypto.Hash (Tag (TagOT), hashTaggedParts, truncBits)
import Prov.Crypto.Random (Rng, randomBelow)
import Prov.OT.Group
import Prov.Protocol.Channel

-- | Messages are 16 bytes (one label).
otMessageBytes :: Int
otMessageBytes = 16

data SenderState = SenderState
  { ssSecret :: Integer  -- ^ a
  , ssA      :: Integer  -- ^ A = g^a
  , ssAinvA  :: Integer  -- ^ (A^a)^-1 mod p, so (B/A)^a = B^a · ssAinvA
  }

newtype ReceiverState = ReceiverState [ByteString]  -- ^ the keys kᵢ

kdf :: Group -> Int -> Integer -> Integer -> Integer -> ByteString
kdf gr i a b k =
  truncBits 128 (hashTaggedParts TagOT [B.singleton 1, u32be i, encodeElement gr a, encodeElement gr b, encodeElement gr k])

u32be :: Int -> ByteString
u32be i = B.pack [fromIntegral (i `shiftR` s) | s <- [24, 16, 8, 0]]

xorBytes :: ByteString -> ByteString -> ByteString
xorBytes x y = B.pack (B.zipWith xor x y)

-- | Sender, step 1: pick @a@ and send @A = g^a@.
senderStart :: Group -> Rng -> IO (SenderState, ByteString)
senderStart gr rng = do
  a <- (+ 1) <$> randomBelow rng (grQ gr - 1)
  let bigA = powMod (grG gr) a (grP gr)
      aa = powMod bigA a (grP gr)
  inv <- maybe (protocolError "A^a not invertible") pure (recipMod aa (grP gr))
  pure (SenderState a bigA inv, encodeElement gr bigA)

-- | Receiver, step 2: check @A@, then send one @Bᵢ@ per choice bit.
receiverChoose :: Group -> Rng -> ByteString -> [Bool] -> IO (ReceiverState, ByteString)
receiverChoose gr rng msgA choices = do
  bigA <- maybe (protocolError "OT: A is not a valid group element") pure (decodeElement gr msgA)
  out <- forM (zip [0 ..] choices) $ \(i, c) -> do
    b <- (+ 1) <$> randomBelow rng (grQ gr - 1)
    let gb = powMod (grG gr) b (grP gr)
        bigB = if c then bigA * gb `mod` grP gr else gb
        k = powMod bigA b (grP gr)
    pure (kdf gr i bigA bigB k, encodeElement gr bigB)
  pure (ReceiverState (map fst out), B.concat (map snd out))

-- | Sender, step 3: check every @Bᵢ@ and send both encrypted messages.
senderTransfer :: Group -> SenderState -> ByteString -> [(ByteString, ByteString)] -> IO ByteString
senderTransfer gr st msgBs pairs = do
  let n = length pairs
      eb = elementBytes gr
  expectLength "OT: B values" (n * eb) msgBs
  cts <- zipWithM
    ( \i (m0, m1) -> do
        unless (B.length m0 == otMessageBytes && B.length m1 == otMessageBytes) $
          error "senderTransfer: messages must be 16 bytes"
        bigB <- maybe (protocolError "OT: B is not a valid group element") pure (decodeElement gr (B.take eb (B.drop (i * eb) msgBs)))
        let k0 = powMod bigB (ssSecret st) (grP gr)
            k1 = k0 * ssAinvA st `mod` grP gr
        pure (xorBytes m0 (kdf gr i (ssA st) bigB k0) <> xorBytes m1 (kdf gr i (ssA st) bigB k1))
    )
    [0 ..]
    pairs
  pure (B.concat cts)

-- | Receiver, step 4: decrypt the chosen message of each pair.
receiverFinish :: ReceiverState -> [Bool] -> ByteString -> IO [ByteString]
receiverFinish (ReceiverState keys) choices cts = do
  let n = length keys
  expectLength "OT: ciphertexts" (n * 2 * otMessageBytes) cts
  when (length choices /= n) $ error "receiverFinish: wrong number of choices"
  pure
    [ xorBytes k (B.take otMessageBytes (B.drop ((2 * i + fromEnum c) * otMessageBytes) cts))
    | (i, k, c) <- zip3 [0 ..] keys choices
    ]

-- | Run the sender side over a channel.
coSend :: Group -> Rng -> Channel -> [(ByteString, ByteString)] -> IO ()
coSend gr rng ch pairs = do
  (st, msgA) <- senderStart gr rng
  send ch msgA
  msgBs <- recv ch
  senderTransfer gr st msgBs pairs >>= send ch

-- | Run the receiver side over a channel.
coReceive :: Group -> Rng -> Channel -> [Bool] -> IO [ByteString]
coReceive gr rng ch choices = do
  msgA <- recv ch
  (st, msgBs) <- receiverChoose gr rng msgA choices
  send ch msgBs
  recv ch >>= receiverFinish st choices
