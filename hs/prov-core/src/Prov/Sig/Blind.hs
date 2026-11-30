-- | Chaum blinding, signing and unblinding (spec §7.2 steps 1, 7, 8; §10.4).
--
-- 1. Bob picks @r ∈ Z_N^*@ and forms @m' = FDH_N(m) · r^3 mod N@.
-- 2. Alice returns @s' = m'^d mod N@, which equals @σ · r@
--    because @r^(3d) ≡ r@.
-- 3. Bob computes @σ = s' · r^-1 mod N@ and checks @σ^3 ≡ FDH_N(m)@.
--
-- In the real protocol, @m'@ is computed /inside the garbled circuit/ and
-- Alice learns it only from the circuit's output; 'blindValue' is the
-- plaintext version that Bob uses to know what to expect.
--
-- Worked example (spec §10.4, a __toy__ key): @N = 55@, @d = 27@,
-- @FDH = 7@, @r = 2@. Then @m' = 7 · 8 mod 55 = 1@, @s' = 1@,
-- @r^-1 = 28@, @σ = 28@, and @28^3 mod 55 = 7@.
module Prov.Sig.Blind
  ( sampleBlinding
  , blindValue
  , signBlinded
  , unblind
  , unblindChecked
  ) where

import Data.ByteString (ByteString)

import Prov.Crypto.Bignum (powMod, recipMod)
import Prov.Crypto.Random (Rng, randomBelow)
import Prov.Sig.FDH (fdh)
import Prov.Sig.RSA

-- | A uniform @r ∈ Z_N^*@ (nonzero and coprime to @N@).
sampleBlinding :: Rng -> PublicKey -> IO Integer
sampleBlinding rng pk = do
  r <- randomBelow rng (pkN pk)
  if r /= 0 && gcd r (pkN pk) == 1 then pure r else sampleBlinding rng pk

-- | @m' = x · r^3 mod N@, where @x = FDH_N(m)@.
blindValue :: PublicKey -> Integer -> Integer -> Integer
blindValue pk x r = x * powMod r (pkE pk) (pkN pk) `mod` pkN pk

-- | Alice's step 7: @s' = m'^d mod N@.
signBlinded :: PrivateKey -> Integer -> Integer
signBlinded = rsaSignRaw

-- | @σ = s' · r^-1 mod N@ ('Nothing' if @r@ has no inverse).
unblind :: PublicKey -> Integer -> Integer -> Maybe Integer
unblind pk r s' = (\ri -> s' * ri `mod` pkN pk) <$> recipMod r (pkN pk)

-- | Step 8 in full: unblind, then check the result against @FDH_N(m)@. A
-- failure means Alice misbehaved.
unblindChecked :: PublicKey -> ByteString -> Integer -> Integer -> Either String Integer
unblindChecked pk m r s' = case unblind pk r s' of
  Nothing -> Left "r is not invertible mod N"
  Just sigma
    | rsaVerifyRaw pk (fdh (pkBits pk) m) sigma -> Right sigma
    | otherwise -> Left "unblinded signature does not verify: Alice returned a wrong s'"
