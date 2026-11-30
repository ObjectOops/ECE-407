-- | The abstract message channel that every party is written against, with
-- an in-memory implementation (implementation notes §3.3).
--
-- A 'Channel' sends and receives whole messages (byte strings); framing is
-- the transport's job. The in-memory pair connects two green threads in one
-- process (tests, the adversary scenarios, and the web demo, where Alice and
-- Bob share a tab). The TCP transport lives in @prov-cli@.
--
-- Protocol code reports a misbehaving peer by throwing 'ProtocolError'.
module Prov.Protocol.Channel
  ( Channel (..)
  , newChannelPair
  , channelCapacity
  , ProtocolError (..)
  , protocolError
  , expectLength
  , runParties
  , recording
  , replayAgainst
  ) where

import Control.Concurrent (forkIO, killThread)
import Control.Concurrent.QSem
import Control.Concurrent.Chan
import Control.Concurrent.MVar
import Control.Exception (Exception (..), SomeException, throwIO, toException, try)
import Control.Monad (unless)
import Data.IORef
import Data.ByteString (ByteString)
import qualified Data.ByteString as B

data Channel = Channel
  { send :: ByteString -> IO ()
  , recv :: IO ByteString
  }

-- | Two connected endpoints: what one sends, the other receives, in order.
--
-- Each direction holds at most 'channelCapacity' unread messages; a sender
-- that gets that far ahead waits. This keeps the garbler in step with the
-- evaluator, so the garbled tables (64 KiB per message) never pile up in
-- memory, even in the single-threaded wasm runtime.
newChannelPair :: IO (Channel, Channel)
newChannelPair = do
  (sendAB, recvAB) <- boundedQueue
  (sendBA, recvBA) <- boundedQueue
  pure (Channel sendAB recvBA, Channel sendBA recvAB)
  where
    boundedQueue = do
      q <- newChan
      slots <- newQSem channelCapacity
      pure (\m -> waitQSem slots >> writeChan q m, readChan q >>= \m -> signalQSem slots >> pure m)

-- | Unread messages allowed per direction (64 × 64 KiB of tables = 4 MiB).
channelCapacity :: Int
channelCapacity = 64

-- | The peer sent something malformed or failed a check.
newtype ProtocolError = ProtocolError String
  deriving (Show)

instance Exception ProtocolError where
  displayException (ProtocolError msg) = msg

protocolError :: String -> IO a
protocolError = throwIO . ProtocolError

-- | Fail unless a received message has exactly the expected length.
expectLength :: String -> Int -> ByteString -> IO ()
expectLength what n msg
  | B.length msg == n = pure ()
  | otherwise = protocolError (what <> ": expected " <> show n <> " bytes, got " <> show (B.length msg))

-- | Run two parties connected by an in-memory channel, each in its own
-- (green) thread, and return both outcomes. If one party fails, the other is
-- stopped (it would otherwise wait forever for a message that never comes)
-- and reported as cancelled.
runParties :: (Channel -> IO a) -> (Channel -> IO b) -> IO (Either SomeException a, Either SomeException b)
runParties partyA partyB = do
  (chA, chB) <- newChannelPair
  done <- newEmptyMVar
  ta <- forkIO (try (partyA chA) >>= putMVar done . Left)
  tb <- forkIO (try (partyB chB) >>= putMVar done . Right)
  first <- takeMVar done
  let cancelled = Left (toException (ProtocolError "cancelled: the other party failed"))
  case first of
    Left ra@(Left _) -> killThread tb >> pure (ra, cancelled)
    Right rb@(Left _) -> killThread ta >> pure (cancelled, rb)
    Left ra -> takeMVar done >>= \second -> pure (ra, either (const cancelled) id second)
    Right rb -> takeMVar done >>= \second -> pure (either id (const cancelled) second, rb)

-- | Wrap a channel so that it records every message sent and received.
-- The action returns @(sent, received)@, each in order.
recording :: Channel -> IO (Channel, IO ([ByteString], [ByteString]))
recording ch = do
  sentRef <- newIORef []
  recvRef <- newIORef []
  let ch' =
        Channel
          { send = \m -> modifyIORef' sentRef (m :) >> send ch m
          , recv = recv ch >>= \m -> modifyIORef' recvRef (m :) >> pure m
          }
  pure (ch', (,) <$> (reverse <$> readIORef sentRef) <*> (reverse <$> readIORef recvRef))

-- | Replay a party against a recorded transcript: the party's 'recv' returns
-- @incoming@ in order, and every message it sends must equal the next one
-- of @expected@. True if the party finishes having consumed both lists
-- exactly. Used by Bob's JKO check to re-run Alice's (deterministic) side
-- of the OT from her revealed seed.
replayAgainst :: [ByteString] -> [ByteString] -> (Channel -> IO ()) -> IO Bool
replayAgainst incoming expected party = do
  inRef <- newIORef incoming
  outRef <- newIORef expected
  let pop ref what = do
        xs <- readIORef ref
        case xs of
          (x : rest) -> writeIORef ref rest >> pure x
          [] -> protocolError ("replay: no more " <> what)
      ch =
        Channel
          { recv = pop inRef "incoming messages"
          , send = \m -> do
              e <- pop outRef "expected messages"
              unless (m == e) (protocolError "replay: a message differs from the transcript")
          }
  r <- try (party ch) :: IO (Either SomeException ())
  restIn <- readIORef inRef
  restOut <- readIORef outRef
  pure (either (const False) (const True) r && null restIn && null restOut)
