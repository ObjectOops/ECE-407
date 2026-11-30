-- | The evaluator (Bob): a circuit backend whose wires are the single label
-- Bob holds for each wire (spec §7.2 step 4).
--
-- XOR is the XOR of the two labels; NOT leaves the label unchanged (the
-- garbler swapped the meanings instead); each AND gate reads its table from
-- the stream and decrypts the row its labels point to (see
-- "Prov.Garble.Garble" for the formulas). Bob never learns which value a
-- label stands for: that needs @Δ@ and the 0-labels, i.e. the seed.
--
-- Evaluation never fails. A malformed table stream (too short or too long)
-- is reported in 'eWellFormed', and Bob must carry on as normal regardless
-- (spec §7.2 step 4, §10.3).
module Prov.Garble.Evaluate
  ( Evaluation (..)
  , evaluate
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import Data.IORef

import Prov.Circuit.DSL
import Prov.Garble.Garble (Scheme (..), tableBytes)
import Prov.Garble.Labels
import Prov.Garble.Stream

data Evaluation = Evaluation
  { eOutputs    :: [Bit Label]  -- ^ Bob's output labels Z (or public constants)
  , eTableHash  :: ByteString   -- ^ hash of the table stream as received
  , eWellFormed :: Bool         -- ^ the stream had exactly the expected length
  }

-- | Evaluate with one label per input, pulling tables from a source (which
-- returns an empty string at the end of the stream).
evaluate :: Scheme -> Circuit -> [Label] -> IO ByteString -> IO Evaluation
evaluate scheme c ins source
  | length ins /= circInputs c = error "evaluate: wrong number of input labels"
  | otherwise = do
      r <- newTableReader source
      counter <- newIORef (0 :: Int)
      let andGate a b = do
            g <- readIORef counter
            writeIORef counter $! g + 1
            t <- readTable r (tableBytes scheme)
            pure $! case scheme of
              HalfGates -> halfGateEval g a b (labelFromBytes t) (labelFromBytes (B.drop 16 t))
              PointPermute ->
                let row = 2 * fromEnum (permuteBit a) + fromEnum (permuteBit b)
                 in hash2 a b (fromIntegral g) `xorL` labelFromBytes (B.drop (16 * row) t)
          be = Backend {bXor = \a b -> pure (xorL a b), bNot = pure, bAnd = andGate}
      outs <- runBuild be (circBuild c (map Var ins))
      (h, ok) <- closeTableReader r
      pure (Evaluation outs h ok)

-- | @C = H(A, j) ⊕ sa·T_G ⊕ H(B, j') ⊕ sb·(T_E ⊕ A)@ with @sa, sb@ the
-- permute bits of the labels held.
halfGateEval :: Int -> Label -> Label -> Label -> Label -> Label
halfGateEval g a b tg te = xorL wg we
  where
    j = fromIntegral (2 * g)
    wg = hash1 a j `xorL` (if permuteBit a then tg else zeroLabel)
    we = hash1 b (j + 1) `xorL` (if permuteBit b then xorL te a else zeroLabel)
