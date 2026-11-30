-- | The TCP transport for issuance (implementation notes §3.3): a
-- 'Channel' over a socket, with each message framed by its length as a
-- 4-byte big-endian number.
module Tcp
  ( listenOn
  , acceptChannel
  , connectChannel
  , socketChannel
  ) where

import Control.Exception (bracketOnError)
import Control.Monad (when)
import Data.Bits (shiftL, shiftR, (.|.))
import qualified Data.ByteString as B
import Network.Socket
import qualified Network.Socket.ByteString as NB

import Prov.Protocol.Channel

-- | Refuse frames above this size (a garbled stream sends 64 KiB chunks; the
-- largest message, base-OT values for @poc@, is about 10 MB).
maxFrame :: Int
maxFrame = 256 * 1024 * 1024

socketChannel :: Socket -> Channel
socketChannel s = Channel {send = sendFrame, recv = recvFrame}
  where
    sendFrame msg = do
      let n = B.length msg
      NB.sendAll s (B.pack [fromIntegral (n `shiftR` sh) | sh <- [24, 16, 8, 0]])
      NB.sendAll s msg
    recvFrame = do
      hdr <- recvExactly 4
      let n = B.foldl' (\acc b -> acc `shiftL` 8 .|. fromIntegral b) 0 hdr
      when (n > maxFrame) $ protocolError ("frame of " <> show n <> " bytes is too large")
      recvExactly n
    recvExactly n = go n []
      where
        go 0 acc = pure (B.concat (reverse acc))
        go k acc = do
          chunk <- NB.recv s (min k (1024 * 1024))
          when (B.null chunk) $ protocolError "the connection was closed"
          go (k - B.length chunk) (chunk : acc)

-- | Listen on a host and port (port 0 picks a free one). Returns the socket
-- and the actual port.
listenOn :: String -> Int -> IO (Socket, Int)
listenOn host port = do
  addr : _ <- getAddrInfo (Just defaultHints {addrFlags = [AI_PASSIVE], addrSocketType = Stream}) (Just host) (Just (show port))
  sock <- socket (addrFamily addr) Stream defaultProtocol
  setSocketOption sock ReuseAddr 1
  bind sock (addrAddress addr)
  listen sock 16
  actual <- socketPort sock
  pure (sock, fromIntegral actual)

acceptChannel :: Socket -> IO (Socket, Channel)
acceptChannel listener = do
  (s, _) <- accept listener
  setSocketOption s NoDelay 1
  pure (s, socketChannel s)

connectChannel :: String -> Int -> IO (Socket, Channel)
connectChannel host port = do
  addr : _ <- getAddrInfo (Just defaultHints {addrSocketType = Stream}) (Just host) (Just (show port))
  bracketOnError (socket (addrFamily addr) Stream defaultProtocol) close $ \s -> do
    connect s (addrAddress addr)
    setSocketOption s NoDelay 1
    pure (s, socketChannel s)
