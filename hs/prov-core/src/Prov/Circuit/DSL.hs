{-# LANGUAGE DerivingStrategies #-}

-- | A small language for boolean circuits, written once and run by several
-- interpreters ("backends").
--
-- __Why not a netlist in memory?__ The @dev@ issuance circuit has about 8M
-- gates (1.6M of them AND); @poc@ far more. Holding the gate list, or a label
-- for every wire, would not fit the browser's 2 GiB wasm heap. Instead a
-- circuit is a /program/ that performs gates through a 'Backend', and gates
-- stream through the backend as they are generated:
--
-- @
--   backend      wire type w     what an AND gate does
--   plaintext    Bool            (&&)                       ("Prov.Circuit.Eval")
--   netlist      Int (wire id)   writes "2 1 a b c AND"     ("Prov.Circuit.Netlist")
--   garbler      label pair      builds a garbled table     (M3)
--   evaluator    one label       decrypts the next table    (M3)
-- @
--
-- Because every backend runs the same code, the plaintext reference, the
-- published circuit hash (spec §4) and the garbling cannot drift apart.
--
-- __Constant folding.__ A wire is a 'Bit': either a 'Const' known to
-- everybody (N, T, the SHA-256 IV, padding) or a 'Var' carried by the
-- backend. Gates with a constant input are simplified away before they reach
-- the backend: @x AND 0 = 0@, @x AND 1 = x@, @x XOR 1 = NOT x@. This is what
-- makes "multiply by the constant N" or "compare with the constant T" cheap,
-- as the cost model in spec §13.1 assumes.
--
-- __Bit order conventions__ used throughout:
--
-- * /Integers/ are lists of bits, least significant first ("LE").
-- * /Byte strings/ (hash inputs and outputs) are lists of bits, most
--   significant bit of the first byte first ("BE"), matching 'Prov.Crypto.Hash.truncBits'.
--
-- __Cost.__ With free-XOR garbling (M3), XOR and NOT cost nothing; only AND
-- gates are expensive. Comments below give AND counts.
module Prov.Circuit.DSL
  ( -- * Wires and backends
    Bit (..)
  , Backend (..)
  , Build
  , runBuild
  , askBackend
  , Circuit (..)
    -- * Gates (with constant folding)
  , xorWith
  , andWith
  , notWith
  , xorB
  , andB
  , notB
  , xnorB
  , orB
  , mux
  , muxN
  , xorN
  , andAll
  , equalConst
  , equalBits
    -- * Constants and conversions
  , constBits
  , constByte
  , constBytesBE
  , constIntegerLE
  , bitsFromBytesBE
  , bytesFromBitsBE
  , integerToBitsLE
  , bitsLEToInteger
  , zeroExtend
    -- * Arithmetic on little-endian integers
  , fullAdd
  , addBits
  , subBits
  , mulBits
  , mulConst
  , mulConstLow
  , condSubConst
  , barrettReduce
  , modMul
  ) where

import Control.Monad (foldM, zipWithM)
import Control.Monad.IO.Class (MonadIO (..))
import Control.Monad.Trans.Reader (ReaderT (..), ask)
import Data.Bits (shiftL, testBit, (.|.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import Data.Word (Word8)

import Prov.Crypto.Bignum (bitLength)

-- | A wire: a public constant, or a value held by the backend.
data Bit w = Const !Bool | Var !w
  deriving (Eq, Show)

-- | What a backend must provide: the three gate types. 'Prov.Circuit.Eval'
-- gives the simplest example.
data Backend w = Backend
  { bXor :: w -> w -> IO w
  , bAnd :: w -> w -> IO w
  , bNot :: w -> IO w
  }

-- | Circuit-building code: it has the backend at hand and can perform gates.
-- (Technically a reader monad over 'IO'; you can read @Build w a@ as "a
-- computation that may emit gates and returns an @a@".)
newtype Build w a = Build (ReaderT (Backend w) IO a)
  deriving newtype (Functor, Applicative, Monad, MonadIO)

runBuild :: Backend w -> Build w a -> IO a
runBuild be (Build r) = runReaderT r be

askBackend :: Build w (Backend w)
askBackend = Build ask

-- | A circuit with a fixed number of input and output bits. 'circBuild' works
-- for /every/ wire type @w@, which is what lets one circuit run on every backend.
data Circuit = Circuit
  { circInputs  :: Int
  , circOutputs :: Int
  , circBuild   :: forall w. [Bit w] -> Build w [Bit w]
  }

-- Gates -----------------------------------------------------------------------

-- | XOR with folding (free in garbling).
xorWith :: Backend w -> Bit w -> Bit w -> IO (Bit w)
xorWith be a b = case (a, b) of
  (Const x, Const y) -> pure (Const (x /= y))
  (Const False, v) -> pure v
  (v, Const False) -> pure v
  (Const True, v) -> notWith be v
  (v, Const True) -> notWith be v
  (Var x, Var y) -> Var <$> bXor be x y
{-# INLINE xorWith #-}

-- | AND with folding (1 AND gate unless an input is constant).
andWith :: Backend w -> Bit w -> Bit w -> IO (Bit w)
andWith be a b = case (a, b) of
  (Const False, _) -> pure (Const False)
  (_, Const False) -> pure (Const False)
  (Const True, v) -> pure v
  (v, Const True) -> pure v
  (Var x, Var y) -> Var <$> bAnd be x y
{-# INLINE andWith #-}

-- | NOT with folding (free in garbling).
notWith :: Backend w -> Bit w -> IO (Bit w)
notWith _ (Const x) = pure (Const (not x))
notWith be (Var x) = Var <$> bNot be x
{-# INLINE notWith #-}

xorB, andB, xnorB, orB :: Bit w -> Bit w -> Build w (Bit w)
xorB a b = askBackend >>= \be -> liftIO (xorWith be a b)
andB a b = askBackend >>= \be -> liftIO (andWith be a b)
xnorB a b = xorB a b >>= notB
-- | @a OR b = a ⊕ b ⊕ ab@ (1 AND).
orB a b = do
  x <- xorB a b
  y <- andB a b
  xorB x y

notB :: Bit w -> Build w (Bit w)
notB a = askBackend >>= \be -> liftIO (notWith be a)

-- | @mux s a b = if s then a else b@, computed as @b ⊕ (s ∧ (a ⊕ b))@ (1 AND).
mux :: Bit w -> Bit w -> Bit w -> Build w (Bit w)
mux s a b = do
  d <- xorB a b
  t <- andB s d
  xorB b t

-- | Bitwise 'mux' over two equal-length vectors (1 AND per bit).
muxN :: Bit w -> [Bit w] -> [Bit w] -> Build w [Bit w]
muxN s = zipWithM (mux s)

xorN :: [Bit w] -> [Bit w] -> Build w [Bit w]
xorN = zipWithM xorB

-- | AND of all bits (@length - 1@ ANDs).
andAll :: [Bit w] -> Build w (Bit w)
andAll = foldM andB (Const True)

-- | Are the bits equal to the constant pattern? (@length - 1@ ANDs; the
-- comparisons with constants are free.)
equalConst :: [Bit w] -> [Bool] -> Build w (Bit w)
equalConst xs cs
  | length xs /= length cs = error "equalConst: length mismatch"
  | otherwise = zipWithM (\x c -> if c then pure x else notB x) xs cs >>= andAll

-- | Are two vectors equal? (@length - 1@ ANDs.)
equalBits :: [Bit w] -> [Bit w] -> Build w (Bit w)
equalBits xs ys
  | length xs /= length ys = error "equalBits: length mismatch"
  | otherwise = zipWithM xnorB xs ys >>= andAll

-- Constants and conversions ------------------------------------------------------

constBits :: [Bool] -> [Bit w]
constBits = map Const

-- | The 8 bits of a byte, most significant first.
constByte :: Word8 -> [Bit w]
constByte b = [Const (testBit b i) | i <- [7, 6 .. 0]]

-- | A byte string as constant bits, BE order.
constBytesBE :: ByteString -> [Bit w]
constBytesBE = constBits . bitsFromBytesBE

-- | A constant integer as @width@ bits, LE order.
constIntegerLE :: Int -> Integer -> [Bit w]
constIntegerLE width = constBits . integerToBitsLE width

-- | Bytes to bits, most significant bit of the first byte first.
bitsFromBytesBE :: ByteString -> [Bool]
bitsFromBytesBE = concatMap (\b -> [testBit b i | i <- [7, 6 .. 0]]) . B.unpack

-- | Inverse of 'bitsFromBytesBE' (the length must be a multiple of 8).
bytesFromBitsBE :: [Bool] -> ByteString
bytesFromBitsBE bs
  | length bs `mod` 8 /= 0 = error "bytesFromBitsBE: length not a multiple of 8"
  | otherwise = B.pack (go bs)
  where
    go [] = []
    go xs = let (byte, rest) = splitAt 8 xs in foldl (\acc x -> acc `shiftL` 1 .|. (if x then 1 else 0)) 0 byte : go rest

-- | The low @width@ bits of a non-negative integer, LE order.
integerToBitsLE :: Int -> Integer -> [Bool]
integerToBitsLE width x
  | x < 0 || bitLength x > width = error ("integerToBitsLE: value does not fit in " <> show width <> " bits")
  | otherwise = [testBit x i | i <- [0 .. width - 1]]

bitsLEToInteger :: [Bool] -> Integer
bitsLEToInteger = foldr (\b acc -> acc * 2 + (if b then 1 else 0)) 0

-- | Pad an LE integer with constant zeros to @width@ bits (or truncate).
zeroExtend :: Int -> [Bit w] -> [Bit w]
zeroExtend width xs = take width (xs ++ repeat (Const False))

-- Arithmetic ---------------------------------------------------------------------

-- | Full adder: @(sum, carry)@. The carry is @c ⊕ ((a ⊕ c) ∧ (b ⊕ c))@, the
-- majority of @a, b, c@ with a single AND. (Check: if @a = b@ the AND is
-- @a ⊕ c@, giving @a@; if @a ≠ b@ one factor is 0, giving @c@.)
fullAdd :: Bit w -> Bit w -> Bit w -> Build w (Bit w, Bit w)
fullAdd (Const x) (Const y) c = do
  -- Both addends known: sum = x ⊕ y ⊕ c, carry = x if x == y, else c. No AND.
  s <- xorB (Const (x /= y)) c
  pure (s, if x == y then Const x else c)
fullAdd a b c = do
  ab <- xorB a b
  s <- xorB ab c
  t1 <- xorB a c
  t2 <- xorB b c
  t3 <- andB t1 t2
  carry <- xorB c t3
  pure (s, carry)

-- | Ripple-carry addition of LE integers. The result has one more bit than
-- the longer input (1 AND per bit).
addBits :: [Bit w] -> [Bit w] -> Build w [Bit w]
addBits xs ys = go (Const False) (zeroExtend n xs) (zeroExtend n ys)
  where
    n = max (length xs) (length ys)
    go c (a : as) (b : bs) = do
      (s, c') <- fullAdd a b c
      (s :) <$> go c' as bs
    go c _ _ = pure [c]

-- | @a − b@ on @n@-bit LE integers, as @(difference mod 2^n, borrow)@, where
-- @borrow@ is 1 exactly when @a < b@. Computed as @a + NOT b + 1@ (1 AND per bit).
subBits :: [Bit w] -> [Bit w] -> Build w ([Bit w], Bit w)
subBits xs ys = do
  nys <- mapM notB (zeroExtend n ys)
  go (Const True) (zeroExtend n xs) nys
  where
    n = max (length xs) (length ys)
    go c (a : as) (b : bs) = do
      (s, c') <- fullAdd a b c
      (rest, borrow) <- go c' as bs
      pure (s : rest, borrow)
    go c _ _ = (,) [] <$> notB c

-- | Schoolbook multiplication: an @a@-bit times @b@-bit product has @a + b@
-- bits. About @2ab@ ANDs (the partial products, then the additions).
mulBits :: [Bit w] -> [Bit w] -> Build w [Bit w]
mulBits xs ys = do
  rows <- zipWithM (\i y -> (replicate i (Const False) ++) <$> mapM (andB y) xs) [0 ..] ys
  acc <- foldM (\acc row -> take width <$> addBits acc row) [] rows
  pure (zeroExtend width acc)
  where
    width = length xs + length ys

-- | Multiply by a public constant: the sum of shifted copies of @x@, one per
-- set bit of @c@. The result has @length x + bitLength c@ bits.
mulConst :: [Bit w] -> Integer -> Build w [Bit w]
mulConst xs c = mulConstLow (length xs + bitLength c) xs c

-- | Like 'mulConst' but only the low @width@ bits of the product (cheaper when
-- only the product modulo @2^width@ is needed).
mulConstLow :: Int -> [Bit w] -> Integer -> Build w [Bit w]
mulConstLow width xs c
  | c < 0 = error "mulConstLow: negative constant"
  | otherwise = zeroExtend width <$> foldM step [] [i | i <- [0 .. bitLength c - 1], testBit c i]
  where
    step acc i = take width <$> addBits acc (take width (replicate i (Const False) ++ xs))

-- | If @x >= n@, subtract @n@ (once). Costs a subtraction and a 'muxN'.
condSubConst :: Integer -> [Bit w] -> Build w [Bit w]
condSubConst n xs = do
  (d, borrow) <- subBits xs (constIntegerLE (length xs) n)
  muxN borrow xs d

-- | @z mod N@ by Barrett reduction with the public constant @N@ of @k@ bits,
-- for any @z < 2^(2k)@ (in particular any product of two @k@-bit numbers,
-- reduced or not). Returns @k@ bits.
--
-- With @μ = ⌊4^k / N⌋@ (precomputed, a constant):
--
-- 1. @q = ⌊⌊z / 2^(k−1)⌋ · μ / 2^(k+1)⌋@, an estimate of @⌊z / N⌋@ that is
--    too small by at most 2. (Each floor loses less than 1, and
--    @z < 2^(2k)@, @N >= 2^(k−1)@ bound the error terms by 1 each.)
-- 2. @r = z − q·N@, so @0 <= r < 3N < 2^(k+2)@. It is enough to compute
--    @r@ modulo @2^(k+2)@, so only the low @k + 2@ bits of @q·N@ are needed.
-- 3. Subtract @N@ up to twice.
--
-- The multiplications are by constants, so most of their ANDs fold away.
barrettReduce :: Integer -> Int -> [Bit w] -> Build w [Bit w]
barrettReduce n k z
  | bitLength n /= k = error "barrettReduce: N must have exactly k bits"
  | otherwise = do
      let z' = zeroExtend (2 * k) z
          mu = (1 `shiftL` (2 * k)) `div` n
          q1 = drop (k - 1) z'
      q2 <- mulConst q1 mu
      let q3 = drop (k + 1) q2
      qn <- mulConstLow (k + 2) q3 n
      (r, _) <- subBits (take (k + 2) z') qn
      r1 <- condSubConst n r
      r2 <- condSubConst n r1
      pure (take k r2)

-- | @a · b mod N@ for @k@-bit inputs (spec §7.1 step 5).
modMul :: Integer -> Int -> [Bit w] -> [Bit w] -> Build w [Bit w]
modMul n k a b = mulBits (zeroExtend k a) (zeroExtend k b) >>= barrettReduce n k
