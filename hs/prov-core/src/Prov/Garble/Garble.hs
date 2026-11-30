-- | The garbler (Alice): a circuit backend whose wires are 0-labels (spec §3.4).
--
-- Running a 'Circuit' with this backend garbles it gate by gate. XOR and NOT
-- are free (see "Prov.Garble.Labels"); each AND gate writes a table to the
-- stream. Two schemes are implemented:
--
-- __'PointPermute'__ (Yao with point-and-permute and free-XOR; 4 rows, 64 B
-- per AND). For an AND gate with input 0-labels @A⁰, B⁰@, pick a fresh
-- output 0-label @C⁰@. For each @(a, b) ∈ {0,1}²@ the row at position
-- @2·perm(Aᵃ) + perm(Bᵇ)@ is @H(Aᵃ, Bᵇ, g) ⊕ C^(a∧b)@, where @g@ is the
-- gate's AND index. The evaluator, holding one label per input, can decrypt
-- exactly the one row its permute bits point to.
--
-- __'HalfGates'__ (Zahur-Rosulek-Evans, EUROCRYPT 2015; 2 rows, 32 B per AND,
-- the default). @a ∧ b@ is split as @a ∧ (r ⊕ (r ⊕ b))@ with @r = perm(B⁰)@,
-- known to the garbler but random to the evaluator, into two "half gates",
-- each of which needs only one ciphertext:
--
-- * the /generator/ half @a ∧ r@: the garbler knows @r@;
-- * the /evaluator/ half @a ∧ (r ⊕ b)@: the evaluator learns @r ⊕ b@,
--   because it is the permute bit of the evaluator's @B@ label.
--
-- With @pa = perm(A⁰)@, @pb = perm(B⁰)@, @j = 2g@, @j' = 2g + 1@:
--
-- @
--   T_G = H(A⁰, j) ⊕ H(A¹, j) ⊕ pb·Δ        W_G⁰ = H(A⁰, j) ⊕ pa·T_G
--   T_E = H(B⁰, j') ⊕ H(B¹, j') ⊕ A⁰         W_E⁰ = H(B⁰, j') ⊕ pb·(T_E ⊕ A⁰)
--   C⁰  = W_G⁰ ⊕ W_E⁰,  table = (T_G, T_E)
-- @
--
-- __Determinism.__ @Δ@, the input labels and (for 'PointPermute') the fresh
-- output labels all come from 'labelAt' on the seed, and gates are garbled
-- in the order the circuit generates them, so the same seed always yields
-- byte-identical tables (needed for JKO, spec §7.2 step 5).
module Prov.Garble.Garble
  ( Scheme (..)
  , tableBytes
  , Garbling (..)
  , inputLabels
  , garble
  , decodeOutputs
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString.Builder as BB
import Data.IORef

import Prov.Circuit.DSL
import Prov.Garble.Labels
import Prov.Garble.Stream

data Scheme = PointPermute | HalfGates
  deriving (Eq, Show, Enum, Bounded)

-- | Bytes of garbled table per AND gate.
tableBytes :: Scheme -> Int
tableBytes PointPermute = 64
tableBytes HalfGates = 32

-- | What the garbler keeps (never sent to Bob before the seed is revealed).
data Garbling = Garbling
  { gDelta      :: Label
  , gInputs     :: [Label]      -- ^ 0-labels of the inputs (the 1-label is @⊕ Δ@)
  , gOutputs    :: [Bit Label]  -- ^ 0-labels of the outputs (or public constants)
  , gTableHash  :: ByteString   -- ^ hash of the table stream
  , gAndGates   :: Int
  }

-- | The 0-labels of the first @n@ inputs, a pure function of the seed. Alice
-- needs them for the OTs before she garbles.
inputLabels :: ByteString -> Int -> [Label]
inputLabels seed n = [labelAt seed t | t <- [1 .. n]]

-- | Garble a circuit from a seed, sending the tables to a sink in chunks.
garble :: Scheme -> ByteString -> Circuit -> (ByteString -> IO ()) -> IO Garbling
garble scheme seed c sink = do
  w <- newTableWriter sink
  counter <- newIORef (0 :: Int)
  let delta = deltaOf seed
      nIn = circInputs c
      ins = inputLabels seed nIn
      label (Label hi lo) = BB.word64BE hi <> BB.word64BE lo
      andGate a b = do
        g <- readIORef counter
        writeIORef counter $! g + 1
        case scheme of
          HalfGates -> do
            let (c0, tg, te) = halfGate delta (fromIntegral g) a b
            writeTable w (label tg <> label te) 32
            pure c0
          PointPermute -> do
            let c0 = labelAt seed (nIn + 1 + g)
                rows = pointPermuteRows delta (fromIntegral g) a b c0
            writeTable w (foldMap label rows) 64
            pure c0
      be = Backend {bXor = \a b -> pure (xorL a b), bNot = \a -> pure (xorL a delta), bAnd = andGate}
  outs <- runBuild be (circBuild c (map Var ins))
  h <- closeTableWriter w
  n <- readIORef counter
  pure (Garbling delta ins outs h n)

-- | The half-gates table for one AND gate: @(C⁰, T_G, T_E)@.
halfGate :: Label -> Int -> Label -> Label -> (Label, Label, Label)
halfGate delta g a0 b0 = (xorL wg0 we0, tg, te)
  where
    j = fromIntegral (2 * g)
    j' = j + 1
    a1 = xorL a0 delta
    b1 = xorL b0 delta
    pa = permuteBit a0
    pb = permuteBit b0
    ha0 = hash1 a0 j
    hb0 = hash1 b0 j'
    tg = ha0 `xorL` hash1 a1 j `xorL` (if pb then delta else zeroLabel)
    wg0 = ha0 `xorL` (if pa then tg else zeroLabel)
    te = hb0 `xorL` hash1 b1 j' `xorL` a0
    we0 = hb0 `xorL` (if pb then xorL te a0 else zeroLabel)

-- | The four rows of a point-and-permute AND table, in row order.
pointPermuteRows :: Label -> Int -> Label -> Label -> Label -> [Label]
pointPermuteRows delta g a0 b0 c0 = map snd (sortOn' fst entries)
  where
    entries =
      [ (2 * fromEnum (permuteBit aa) + fromEnum (permuteBit bb), hash2 aa bb (fromIntegral g) `xorL` (if a && b then xorL c0 delta else c0))
      | a <- [False, True]
      , b <- [False, True]
      , let aa = if a then xorL a0 delta else a0
      , let bb = if b then xorL b0 delta else b0
      ]
    sortOn' f xs = [x | i <- [0 .. 3 :: Int], x <- xs, f x == i]

-- | Decode the evaluator's output labels using the garbler's 0-labels:
-- @W⁰ ↦ 0@, @W⁰ ⊕ Δ ↦ 1@, anything else is invalid ('Nothing'). Alice does
-- this in step 6; Bob does it in step 5, after regenerating from the seed.
decodeOutputs :: Label -> [Bit Label] -> [Bit Label] -> Maybe [Bool]
decodeOutputs delta zeros got
  | length zeros /= length got = Nothing
  | otherwise = mapM one (zip zeros got)
  where
    one (Const x, Const y) | x == y = Just x
    one (Var w0, Var l)
      | l == w0 = Just False
      | l == xorL w0 delta = Just True
    one _ = Nothing
