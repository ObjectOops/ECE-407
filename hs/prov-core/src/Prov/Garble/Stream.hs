-- | Streaming the garbled tables (spec §7.2 step 3 and its implementation note).
--
-- The garbler writes tables through a 'TableWriter' that buffers them into
-- chunks of about 64 KiB, hands each chunk to a sink (the channel to Bob, or
-- nothing when Bob regenerates), and keeps a running hash of everything
-- written. The evaluator reads through a 'TableReader' that pulls chunks
-- from a source and hashes what it consumes. JKO check (a) then compares the
-- two hashes instead of storing the tables.
--
-- The table-stream hash is @H(0A ‖ all table bytes)@.
module Prov.Garble.Stream
  ( -- * Writing
    TableWriter
  , newTableWriter
  , writeTable
  , closeTableWriter
    -- * Reading
  , TableReader
  , newTableReader
  , readTable
  , closeTableReader
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import qualified Data.ByteString.Builder as BB
import qualified Data.ByteString.Lazy as BL
import Data.IORef

import Prov.Crypto.Hash (HashCtx, Tag (TagGarble), hashFinal, hashInit, hashUpdate)

chunkSize :: Int
chunkSize = 64 * 1024

data WState = WState !BB.Builder !Int !HashCtx

-- | Buffers table bytes and passes them on in chunks.
data TableWriter = TableWriter (ByteString -> IO ()) (IORef WState)

newTableWriter :: (ByteString -> IO ()) -> IO TableWriter
newTableWriter sink = TableWriter sink <$> newIORef (WState mempty 0 (hashInit TagGarble))

writeTable :: TableWriter -> BB.Builder -> Int -> IO ()
writeTable w@(TableWriter _ ref) b len = do
  WState acc n ctx <- readIORef ref
  writeIORef ref (WState (acc <> b) (n + len) ctx)
  if n + len >= chunkSize then flushWriter w else pure ()

flushWriter :: TableWriter -> IO ()
flushWriter (TableWriter sink ref) = do
  WState acc _ ctx <- readIORef ref
  let chunk = BL.toStrict (BB.toLazyByteString acc)
  sink chunk
  writeIORef ref (WState mempty 0 (hashUpdate ctx chunk))

-- | Flush the remaining bytes and return the hash of the whole stream.
closeTableWriter :: TableWriter -> IO ByteString
closeTableWriter w@(TableWriter _ ref) = do
  WState _ n _ <- readIORef ref
  if n > 0 then flushWriter w else pure ()
  WState _ _ ctx <- readIORef ref
  pure (hashFinal ctx)

-- | Unread bytes of the current chunk, the running hash, whether the stream
-- is still well-formed, and whether the end of the stream (an empty chunk)
-- has been seen.
data RState = RState !ByteString !HashCtx !Bool !Bool

-- | Pulls chunks from a source on demand. The source returns an empty string
-- once the stream has ended; the reader never pulls past that marker, so
-- the next message on the channel is left alone.
data TableReader = TableReader (IO ByteString) (IORef RState)

newTableReader :: IO ByteString -> IO TableReader
newTableReader source = TableReader source <$> newIORef (RState B.empty (hashInit TagGarble) True False)

-- | The next @len@ bytes. If the stream ends early, the missing bytes are
-- zeros and the reader remembers that the stream was malformed: the
-- evaluator must carry on regardless (spec §7.2 step 4), so it never fails
-- here.
readTable :: TableReader -> Int -> IO ByteString
readTable (TableReader source ref) len = go []
  where
    go acc = do
      RState buf ctx ok ended <- readIORef ref
      let have = sum (map B.length acc)
          need = len - have
      if B.length buf >= need
        then do
          let (now, rest) = B.splitAt need buf
          writeIORef ref (RState rest (hashUpdate ctx now) ok ended)
          pure (B.concat (reverse (now : acc)))
        else do
          next <- if ended then pure B.empty else source
          if B.null next
            then do
              writeIORef ref (RState B.empty (hashUpdate ctx buf) False True)
              pure (B.concat (reverse (B.replicate (need - B.length buf) 0 : buf : acc)))
            else do
              writeIORef ref (RState next (hashUpdate ctx buf) ok False)
              go (buf : acc)

-- | Finish reading: the hash of the bytes consumed, and whether the stream
-- had exactly the right length (no early end, nothing left over). Any
-- leftover chunks are drained up to the end marker, so that they cannot be
-- mistaken for the protocol's next message.
closeTableReader :: TableReader -> IO (ByteString, Bool)
closeTableReader (TableReader source ref) = do
  RState buf ctx ok ended <- readIORef ref
  extra <- if ended then pure False else drain (not (B.null buf))
  pure (hashFinal ctx, ok && not extra)
  where
    drain seenExtra = do
      next <- source
      if B.null next then pure seenExtra else drain True
