-- | Netlist backends: count gates, emit the circuit as a Bristol Fashion
-- file, and hash that file (spec §4: the published circuit description).
--
-- The emitted file is standard Bristol Fashion (see "Prov.Circuit.Bristol"):
--
-- * one input (Bob's, since Alice has none, spec §7.1) of @circInputs@ bits,
--   on wires @0 …@; one output of @circOutputs@ bits;
-- * gates in the order the circuit generates them, each writing a fresh wire;
-- * finally one @EQW@ (copy) per output, or @EQ@ for an output that is a
--   constant, so that the outputs are the last wires as the format requires.
--
-- Public constants such as @N@ and @T@ never appear as wires: constant
-- folding ("Prov.Circuit.DSL") absorbs them into the gate structure (for
-- example, comparing with a 0 bit of @T@ becomes an @INV@). The netlist, and
-- hence its hash, still changes whenever @N@ or @T@ changes.
--
-- The __circuit hash__ is plain SHA-256 of the file bytes, the same as
-- @sha256sum@ of the file that @prov circuit emit@ writes. Emitting needs
-- the gate count up front (for the header), so it runs the circuit twice:
-- once to count, once to write. Lines are streamed to a sink in chunks, so
-- the netlist is never held in memory.
module Prov.Circuit.Netlist
  ( GateCounts (..)
  , totalGates
  , countGates
  , emitNetlist
  , netlistHash
  ) where

import qualified Crypto.Hash.SHA256 as SHA
import Control.Monad (forM_, when)
import Data.ByteString (ByteString)
import qualified Data.ByteString.Builder as BB
import qualified Data.ByteString.Lazy as BL
import Data.IORef

import Prov.Circuit.DSL

data GateCounts = GateCounts
  { gcAnd :: !Int
  , gcXor :: !Int
  , gcInv :: !Int
  }
  deriving (Eq, Show)

totalGates :: GateCounts -> Int
totalGates (GateCounts a x i) = a + x + i

-- | Count the gates that reach the backend (after constant folding).
countGates :: Circuit -> IO GateCounts
countGates c = do
  ref <- newIORef (GateCounts 0 0 0)
  let bump f = modifyIORef' ref f
      be =
        Backend
          { bXor = \_ _ -> bump (\g -> g {gcXor = gcXor g + 1})
          , bAnd = \_ _ -> bump (\g -> g {gcAnd = gcAnd g + 1})
          , bNot = \_ -> bump (\g -> g {gcInv = gcInv g + 1})
          }
  _ <- runBuild be (circBuild c (replicate (circInputs c) (Var ())))
  readIORef ref

-- | Write the netlist to a sink, in chunks. Returns the gate counts.
emitNetlist :: Circuit -> (ByteString -> IO ()) -> IO GateCounts
emitNetlist c sink = do
  counts <- countGates c
  let nIn = circInputs c
      nOut = circOutputs c
      inner = totalGates counts
  buf <- newIORef (mempty :: BB.Builder, 0 :: Int)
  next <- newIORef nIn
  let flush = do
        (b, _) <- readIORef buf
        mapM_ sink (BL.toChunks (BB.toLazyByteString b))
        writeIORef buf (mempty, 0)
      line b = do
        (acc, n) <- readIORef buf
        writeIORef buf (acc <> b <> BB.char7 '\n', n + 1)
        when (n + 1 >= 4096) flush
      fresh = do
        w <- readIORef next
        writeIORef next (w + 1)
        pure w
      gate2 op a b' = do
        o <- fresh
        line (BB.string7 "2 1 " <> BB.intDec a <> BB.char7 ' ' <> BB.intDec b' <> BB.char7 ' ' <> BB.intDec o <> BB.char7 ' ' <> BB.string7 op)
        pure o
      be =
        Backend
          { bXor = gate2 "XOR"
          , bAnd = gate2 "AND"
          , bNot = \a -> do
              o <- fresh
              line (BB.string7 "1 1 " <> BB.intDec a <> BB.char7 ' ' <> BB.intDec o <> BB.string7 " INV")
              pure o
          }
  line (BB.intDec (inner + nOut) <> BB.char7 ' ' <> BB.intDec (nIn + inner + nOut))
  line (BB.string7 "1 " <> BB.intDec nIn)
  line (BB.string7 "1 " <> BB.intDec nOut)
  line mempty
  outs <- runBuild be (circBuild c (map Var [0 .. nIn - 1]))
  when (length outs /= nOut) $ error "emitNetlist: circuit returned the wrong number of outputs"
  forM_ outs $ \o -> do
    w <- fresh
    case o of
      Var a -> line (BB.string7 "1 1 " <> BB.intDec a <> BB.char7 ' ' <> BB.intDec w <> BB.string7 " EQW")
      Const b -> line (BB.string7 "1 1 " <> BB.char7 (if b then '1' else '0') <> BB.char7 ' ' <> BB.intDec w <> BB.string7 " EQ")
  flush
  pure counts

-- | SHA-256 of the emitted netlist, and the gate counts.
netlistHash :: Circuit -> IO (ByteString, GateCounts)
netlistHash c = do
  ctx <- newIORef SHA.init
  counts <- emitNetlist c (\chunk -> modifyIORef' ctx (`SHA.update` chunk))
  h <- SHA.finalize <$> readIORef ctx
  pure (h, counts)
