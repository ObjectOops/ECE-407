{-# LANGUAGE OverloadedStrings #-}

-- | The party subcommands of @prov@ (implementation notes §2): key
-- generation, the membership tree, Charlie's signing, issuance over TCP,
-- signature checks, and the published circuit.
module Parties
  ( Settings (..)
  , aliceKeygen
  , charlieKeygen
  , aliceTree
  , charlieSign
  , ServeOptions (..)
  , aliceServe
  , IssueOptions (..)
  , bobIssue
  , verifySig
  , circuitInfo
  ) where

import Control.Concurrent (forkIO)
import Control.Exception (SomeException, displayException, finally, try)
import Control.Monad (forever, unless, void, when)
import Data.Aeson
import Data.Aeson.Types (parseEither)
import qualified Data.ByteString as B
import qualified Data.ByteString.Char8 as BC
import qualified Data.ByteString.Lazy as BL
import Data.IORef
import Data.List (elemIndex)
import Network.Socket (close)
import System.Exit (exitFailure)
import System.IO

import Files
import Prov.Circuit.DSL (Circuit (..))
import Prov.Circuit.Netlist
import Prov.Circuit.Provenance (provenanceCircuit)
import Prov.Circuit.Sha256 (Sha256Circuit)
import Prov.Crypto.Bignum (bytesToInteger, integerToBytes)
import Prov.Crypto.Hash (messageDigest)
import Prov.Crypto.Random (systemRng)
import Prov.Garble.Garble (Scheme (..))
import Prov.OT (OTMode (..))
import Prov.Profile
import Prov.Protocol.Alice
import Prov.Protocol.Bob
import Prov.Protocol.Channel
import Prov.Protocol.Charlie
import Prov.Protocol.Messages
import Prov.Sig.FDH (verifyDigest)
import Prov.Sig.Lamport (CharlieKey (..), charlieRoot, sigRoot)
import qualified Prov.Sig.Lamport as Lamport
import Prov.Sig.Merkle
import Prov.Sig.RSA
import Prov.Wire
import Tcp

-- | Issuance settings both parties must agree on.
data Settings = Settings
  { setScheme :: Scheme
  , setOT     :: OTMode
  }

say :: String -> IO ()
say s = hPutStrLn stderr s >> hFlush stderr

die' :: String -> IO a
die' msg = say ("error: " <> msg) >> exitFailure

-- Key generation ---------------------------------------------------------------

aliceKeygen :: Profile -> FilePath -> FilePath -> IO ()
aliceKeygen p keyPath pubPath = do
  sk <- generateKey systemRng (rsaBits p)
  writeJSON keyPath (AlicePrivate p sk)
  writeJSON pubPath (AlicePublic (profileName p) (skPublic sk))
  say ("wrote " <> keyPath <> " (private) and " <> pubPath <> " (public)")

-- | Charlie's key tree. Prints @{"root": R_C}@, which Charlie registers with Alice.
charlieKeygen :: Profile -> FilePath -> IO ()
charlieKeygen p path = do
  seed <- systemRng 32
  let key = charlieKeygen' seed
  writeJSON path (CharlieFile p seed 0 (treeLeaves (ckTree key)))
  BL.putStr (encode (object ["root" .= Hex (charlieRoot key)]) <> "\n")
  say ("wrote " <> path <> " (private): " <> show (2 ^ charlieHeight p :: Int) <> " one-time keys")
  where
    charlieKeygen' = Lamport.charlieKeygen p

-- | Alice's membership tree for the given Charlie roots (spec §3.2).
aliceTree :: Profile -> Int -> [B.ByteString] -> FilePath -> IO ()
aliceTree p epoch roots path = do
  when (any ((/= lambdaBytes) . B.length) roots) $ die' "each Charlie root must be 16 bytes"
  tree <- buildMembershipTree systemRng (memberHeight p) roots
  writeJSON path (membershipPublic epoch tree)
  say ("wrote " <> path <> ": T = " <> BC.unpack (BL.toStrict (encode (Hex (treeRoot tree)))) <> ", " <> show (length roots) <> (if length roots == 1 then " witness" else " witnesses") <> " in " <> show (2 ^ memberHeight p :: Int) <> " slots")

-- Charlie --------------------------------------------------------------------------

-- | Witness an image: sign @m@ for @(h_I, f)@ with the next leaf. Charlie's
-- counter is saved /before/ the signature is written (never reuse a leaf).
charlieSign :: FilePath -> FilePath -> B.ByteString -> B.ByteString -> FilePath -> IO ()
charlieSign charliePath treePath hI f out = do
  cf <- readJSON charliePath
  tree <- readJSON treePath
  when (B.length hI /= 32 || B.length f /= 8) $ die' "h_I must be 32 bytes and f 8 bytes"
  let key = charlieKey cf
      leaves = mpLeaves tree
  idx <- maybe (die' "this Charlie's root is not in the membership tree") pure (elemIndex (memberLeaf (charlieRoot key)) leaves)
  let st = CharlieState key (cfNextLeaf cf) idx (authPath (buildTree leaves) idx)
  (w, st') <- either die' pure (witness st hI f)
  writeJSON charliePath cf {cfNextLeaf = chNextLeaf st'}
  writeJSON out w
  say ("signed with leaf " <> show (cfNextLeaf cf) <> " of " <> show (length (cfLeaves cf)))

-- Issuance ------------------------------------------------------------------------

-- | The circuit for Alice's key and the published tree.
publishedCircuit :: Sha256Circuit -> Profile -> PublicKey -> MembershipPublic -> IO Circuit
publishedCircuit sha p pk tree = do
  when (mpHeight tree /= memberHeight p) $ die' "the membership tree's height does not match the profile"
  when (buildTreeRoot (mpLeaves tree) /= mpRoot tree) $ die' "the membership tree's leaves do not hash to its root"
  pure (provenanceCircuit sha p pk (mpRoot tree))
  where
    buildTreeRoot = treeRoot . buildTree

-- | The settings both sides compare before issuance, so a mismatch gives a
-- clear error instead of a failed JKO check.
hello :: Profile -> PublicKey -> MembershipPublic -> Settings -> Value
hello p pk tree s =
  object
    [ "profile" .= profileName p
    , "n" .= hexInteger (modulusBytes pk) (pkN pk)
    , "t" .= Hex (mpRoot tree)
    , "scheme" .= show (setScheme s)
    , "ot" .= show (setOT s)
    ]

progressPrinter :: String -> IO Progress
progressPrinter who = do
  lastMB <- newIORef (0 :: Int)
  pure
    Progress
      { onPhase = \ph -> say (who <> ": " <> show ph)
      , onTableBytes = \n -> do
          let mb = n `div` (16 * 1024 * 1024)
          seen <- readIORef lastMB
          when (mb > seen) $ writeIORef lastMB mb >> say (who <> ": tables " <> show (mb * 16) <> " MiB")
      }

data ServeOptions = ServeOptions
  { soKey      :: FilePath
  , soTree     :: FilePath
  , soHost     :: String
  , soPort     :: Int
  , soSettings :: Settings
  , soOnce     :: Bool
  }

-- | Serve issuance sessions. Prints @listening on HOST:PORT@ on stdout once ready.
aliceServe :: Sha256Circuit -> ServeOptions -> IO ()
aliceServe sha o = do
  AlicePrivate p sk <- readJSON (soKey o)
  tree <- readJSON (soTree o)
  circ <- publishedCircuit sha p (skPublic sk) tree
  (listener, port) <- listenOn (soHost o) (soPort o)
  putStrLn ("listening on " <> soHost o <> ":" <> show port) >> hFlush stdout
  counter <- newIORef (0 :: Int)
  let expected = hello p (skPublic sk) tree (soSettings o)
      session (s, ch) = do
        n <- atomicModifyIORef' counter (\c -> (c + 1, c + 1))
        let who = "alice[" <> show n <> "]"
            run = do
              theirs <- recv ch
              if decodeStrict theirs == Just expected
                then do
                  send ch (BL.toStrict (encode (object ["ok" .= True])))
                  progress <- progressPrinter who
                  let cfg = AliceConfig sk circ (setScheme (soSettings o)) (setOT (soSettings o)) systemRng progress
                  _ <- runAlice cfg honestAlice ch
                  say (who <> ": signed")
                  pure True
                else do
                  send ch (BL.toStrict (encode (object ["ok" .= False, "error" .= ("settings differ from Alice's: " <> BC.unpack (BL.toStrict (encode expected)))])))
                  say (who <> ": refused, settings differ")
                  pure False
        r <- try run `finally` close s
        case r of
          Left (e :: SomeException) -> say (who <> ": failed: " <> displayException e) >> pure False
          Right ok -> pure ok
  if soOnce o
    then acceptChannel listener >>= session >>= \ok -> close listener >> unless ok exitFailure
    else forever (acceptChannel listener >>= void . forkIO . void . session)

data IssueOptions = IssueOptions
  { ioPublic   :: FilePath
  , ioTree     :: FilePath
  , ioWitness  :: FilePath
  , ioHost     :: String
  , ioPort     :: Int
  , ioSettings :: Settings
  , ioOut      :: FilePath
  }

-- | Bob's side of issuance over TCP. Writes the issued signature as JSON.
bobIssue :: Sha256Circuit -> IssueOptions -> IO ()
bobIssue sha o = do
  AlicePublic pname pk <- readJSON (ioPublic o)
  p <- maybe (die' ("unknown profile " <> pname)) pure (profileByName pname)
  tree <- readJSON (ioTree o)
  w <- readJSON (ioWitness o)
  when (wProfile w /= pname) $ die' "the witness is for a different profile"
  -- Check the witness locally first: a bad one would only make Alice refuse.
  let rootOK = do
        rootC <- sigRoot p (wMessage w) (wSig w)
        pure (rootFromPath (memberLeaf rootC) (wMemberIndex w) (wMemberPath w) == mpRoot tree)
  unless (rootOK == Just True) $ die' "the witness does not verify against the membership tree T"
  circ <- publishedCircuit sha p pk tree
  (s, ch) <- connectChannel (ioHost o) (ioPort o)
  send ch (BL.toStrict (encode (hello p pk tree (ioSettings o))))
  reply <- recv ch
  case decodeStrict reply >>= parseMaybe' of
    Just True -> pure ()
    _ -> close s >> die' ("Alice refused the session: " <> BC.unpack reply)
  progress <- progressPrinter "bob"
  let cfg = BobConfig p pk circ (setScheme (ioSettings o)) (setOT (ioSettings o)) systemRng progress
  r <- try (runBob cfg honestBob w ch) `finally` close s
  case r of
    Left (e :: SomeException) -> die' (displayException e)
    Right res -> do
      writeJSON (ioOut o) (IssuedSignature pname (wMessage w) (integerToBytes (modulusBytes pk) (bobSignature res)))
      say ("bob: wrote " <> ioOut o)
  where
    parseMaybe' v = either (const Nothing) Just (parseEither (withObject "reply" (.: "ok")) v)

-- Verification --------------------------------------------------------------------

-- | Check signatures, one JSON object per line on stdin,
-- @{"h_i": hex, "f": hex, "sigma": hex}@, answering @{"valid": bool}@ per line
-- (or @{"error": text}@ for a malformed line). Runs until end of input, so
-- the geometry search can keep one process open.
verifySig :: FilePath -> IO ()
verifySig pubPath = do
  AlicePublic pname pk <- readJSON pubPath
  p <- maybe (die' ("unknown profile " <> pname)) pure (profileByName pname)
  hSetBuffering stdout LineBuffering
  let answer line = case decodeStrict line >>= either (const Nothing) Just . parseEither request of
        Nothing -> object ["error" .= ("expected {\"h_i\", \"f\", \"sigma\"} in hex" :: String)]
        Just (hI, f, sigma)
          | B.length hI /= 32 || B.length f /= 8 || B.length sigma /= modulusBytes pk -> object ["valid" .= False]
          | otherwise -> object ["valid" .= verifyDigest pk (messageDigest (digestBits p) hI f) (bytesToInteger sigma)]
      request = withObject "request" $ \r -> (,,) <$> (unHex <$> r .: "h_i") <*> (unHex <$> r .: "f") <*> (unHex <$> r .: "sigma")
      loop = do
        eof <- isEOF
        unless eof $ do
          line <- BC.getLine
          unless (B.null line) $ BL.putStr (encode (answer line) <> "\n")
          loop
  loop

-- | Describe (and optionally emit) the published circuit C_{N,T} (spec §4).
circuitInfo :: Sha256Circuit -> FilePath -> FilePath -> Maybe FilePath -> IO ()
circuitInfo sha pubPath treePath emitPath = do
  AlicePublic pname pk <- readJSON pubPath
  p <- maybe (die' ("unknown profile " <> pname)) pure (profileByName pname)
  tree <- readJSON treePath
  circ <- publishedCircuit sha p pk tree
  (h, counts) <- netlistHash circ
  case emitPath of
    Nothing -> pure ()
    Just path -> withBinaryFile path WriteMode $ \hdl -> void (emitNetlist circ (B.hPut hdl))
  BL.putStr . (<> "\n") . encode $
    object
      [ "profile" .= pname
      , "netlist_sha256" .= Hex h
      , "inputs" .= circInputs circ
      , "outputs" .= circOutputs circ
      , "gates" .= object ["and" .= gcAnd counts, "xor" .= gcXor counts, "inv" .= gcInv counts]
      ]
