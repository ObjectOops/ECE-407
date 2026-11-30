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
  , ProtocolError (..)
  , protocolError
  , expectLength
  , runParties
  ) where

import Control.Concurrent (forkIO, killThread)
import Control.Concurrent.Chan
import Control.Concurrent.MVar
import Control.Exception (Exception, SomeException, throwIO, toException, try)
import Data.ByteString (ByteString)
import qualified Data.ByteString as B

data Channel = Channel
  { send :: ByteString -> IO ()
  , recv :: IO ByteString
  }

-- | Two connected endpoints: what one sends, the other receives, in order.
newChannelPair :: IO (Channel, Channel)
newChannelPair = do
  aToB <- newChan
  bToA <- newChan
  pure (Channel (writeChan aToB) (readChan bToA), Channel (writeChan bToA) (readChan aToB))

-- | The peer sent something malformed or failed a check.
newtype ProtocolError = ProtocolError String
  deriving (Show)

instance Exception ProtocolError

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
