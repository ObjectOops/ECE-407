{-# LANGUAGE OverloadedStrings #-}

-- | Bristol Fashion circuits: parsing, and replaying a parsed circuit through
-- any 'Backend' (spec §13.1; implementation notes §4.2).
--
-- The format, as used by the vendored @circuits/sha256.txt@:
--
-- @
--   135073 135841        number of gates, number of wires
--   2 512 256            number of inputs, then their widths
--   1 256                number of outputs, then their widths
--
--   2 1 a b c XOR        one gate per line: nIn nOut inputs… outputs… OP
--   1 1 a c INV
-- @
--
-- Input wires come first (wires @0 … Σ widths − 1@, in input order), and the
-- outputs are the last wires. Supported operations: @XOR@, @AND@, @INV@,
-- @EQW@ (copy a wire) and @EQ@ (set a wire to the constant 0 or 1, given in
-- place of the input wire). @MAND@ is not supported.
--
-- This module knows nothing about SHA-256; it replays wires in file order.
-- How the bits of a SHA-256 block map onto the file's input wires (the bit
-- order the file does not document) is handled in "Prov.Circuit.Sha256".
--
-- The parser takes the file's bytes rather than a path, because
-- @prov-core@ does no file I/O (it must also run in the browser).
module Prov.Circuit.Bristol
  ( Bristol (..)
  , Op (..)
  , parseBristol
  , runBristol
  , bristolAndCount
  ) where

import Control.Monad (forM_, when)
import Control.Monad.IO.Class (liftIO)
import qualified Data.ByteString.Char8 as BC
import Data.Int (Int32)
import qualified Data.Vector.Mutable as MV
import qualified Data.Vector.Unboxed as VU
import Data.Word (Word8)

import Prov.Circuit.DSL

data Op = OpXor | OpAnd | OpInv | OpEqw | OpEq
  deriving (Eq, Show, Enum)

-- | A parsed circuit. Gates are stored as four parallel unboxed vectors
-- (operation, first input, second input, output), which is compact: the
-- SHA-256 circuit takes about 2 MB.
data Bristol = Bristol
  { brWires   :: !Int
  , brInputs  :: [Int]          -- ^ widths of the inputs, in order
  , brOutputs :: [Int]          -- ^ widths of the outputs, in order
  , brOps     :: !(VU.Vector Word8)
  , brIn1     :: !(VU.Vector Int32)  -- ^ for 'OpEq': the constant (0 or 1)
  , brIn2     :: !(VU.Vector Int32)  -- ^ unused (0) for one-input gates
  , brOut     :: !(VU.Vector Int32)
  }

-- | Parse a Bristol Fashion file.
parseBristol :: BC.ByteString -> Either String Bristol
parseBristol src = do
  (header, rest) <- splitHeader (filter (not . null) (map BC.words (BC.lines src)))
  (nGates, nWires, ins, outs) <- header
  gates <- mapM parseGate rest
  when (length gates /= nGates) $ Left ("expected " <> show nGates <> " gates, found " <> show (length gates))
  let (ops, a, b, c) = unzip4 gates
  pure (Bristol nWires ins outs (VU.fromList ops) (VU.fromList a) (VU.fromList b) (VU.fromList c))
  where
    splitHeader (l1 : l2 : l3 : gates) = Right (parseHeader l1 l2 l3, gates)
    splitHeader _ = Left "file too short for a Bristol header"
    parseHeader l1 l2 l3 = do
      gw <- ints l1
      is <- ints l2
      os <- ints l3
      case (gw, is, os) of
        ([g, w], ni : ins, no : outs)
          | ni == length ins && no == length outs -> Right (g, w, ins, outs)
        _ -> Left "malformed Bristol header"
    parseGate ws = case ws of
      ["2", "1", a, b, c, op] -> do
        o <- case op of
          "XOR" -> Right OpXor
          "AND" -> Right OpAnd
          _ -> Left ("unsupported two-input gate " <> BC.unpack op)
        (,,,) (enc o) <$> int a <*> int b <*> int c
      ["1", "1", a, c, op] -> do
        o <- case op of
          "INV" -> Right OpInv
          "EQW" -> Right OpEqw
          "EQ" -> Right OpEq
          _ -> Left ("unsupported one-input gate " <> BC.unpack op)
        (,,,) (enc o) <$> int a <*> pure 0 <*> int c
      _ -> Left ("cannot parse gate line: " <> BC.unpack (BC.unwords ws))
    enc = fromIntegral . fromEnum
    int t = case BC.readInt t of
      Just (v, r) | BC.null r -> Right (fromIntegral v)
      _ -> Left ("not a number: " <> BC.unpack t)
    ints = mapM (fmap (fromIntegral :: Int32 -> Int) . int) :: [BC.ByteString] -> Either String [Int]
    unzip4 xs = (map (\(p, _, _, _) -> p) xs, map (\(_, q, _, _) -> q) xs, map (\(_, _, r, _) -> r) xs, map (\(_, _, _, s) -> s) xs)

-- | Run the circuit on the given input bits (all inputs concatenated, in
-- wire order) and return the output bits (all outputs concatenated, in wire
-- order). Constant inputs fold through, so e.g. a constant IV removes gates.
--
-- The wire array is local to this call, so its memory is freed when the
-- call returns; only the outputs survive.
runBristol :: Bristol -> [Bit w] -> Build w [Bit w]
runBristol br inputs = do
  when (length inputs /= sum (brInputs br)) $
    error ("runBristol: expected " <> show (sum (brInputs br)) <> " input bits, got " <> show (length inputs))
  be <- askBackend
  liftIO $ do
    wires <- MV.replicate (brWires br) (Const False)
    forM_ (zip [0 ..] inputs) (uncurry (MV.write wires))
    let n = VU.length (brOps br)
        go i
          | i >= n = pure ()
          | otherwise = do
              let a = fromIntegral (brIn1 br VU.! i)
                  b = fromIntegral (brIn2 br VU.! i)
                  c = fromIntegral (brOut br VU.! i)
              r <- case brOps br VU.! i of
                0 -> do x <- MV.read wires a; y <- MV.read wires b; xorWith be x y
                1 -> do x <- MV.read wires a; y <- MV.read wires b; andWith be x y
                2 -> MV.read wires a >>= notWith be
                3 -> MV.read wires a
                _ -> pure (Const (a /= 0))
              MV.write wires c $! r
              go (i + 1)
    go 0
    let nOut = sum (brOutputs br)
    mapM (MV.read wires) [brWires br - nOut .. brWires br - 1]

-- | Number of AND gates in the file.
bristolAndCount :: Bristol -> Int
bristolAndCount = VU.length . VU.filter (== 1) . brOps
