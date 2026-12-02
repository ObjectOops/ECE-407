{-# LANGUAGE OverloadedStrings #-}

-- | WASI reactor for the web demo (implementation notes §5): the functions
-- that @web/engine.js@ calls through the JSFFI. Linked with @-no-hs-main@,
-- so 'main' is never called. Every @foreign export javascript@ name below
-- must also be listed in the @--export@ linker flag in @prov-web.cabal@.
--
-- Values cross as JSON strings (the encodings of "Prov.Wire"), except the
-- SHA-256 circuit file, which arrives as a @Uint8Array@. Every export except
-- 'provCheck' is asynchronous (it returns a Promise in JavaScript) and
-- answers @{"error": …}@ instead of throwing. 'provCheck' is synchronous
-- because Python's verification loop (@provimg.verify@) calls it directly.
--
-- State: the demo's keys (Alice's key, Charlie's state, and the membership
-- tree) live in one global session, as do the parsed SHA-256 circuit and the
-- published circuit C_{N,T} built from them. Alice and Bob run as two green
-- threads over the in-memory channel ('runParties'), and a tap on each end
-- reports every protocol message to JavaScript as it is sent (spec §7.2).
module Main (main) where

import Control.Exception (SomeException, displayException, evaluate, throwIO, try)
import Control.Monad (unless, when)
import Data.Aeson
import Data.Aeson.Types (Pair, parseEither)
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import qualified Data.ByteString.Internal as BI
import qualified Data.ByteString.Lazy as BL
import Data.IORef
import Data.List (elemIndex)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Word (Word8)
import Foreign.Ptr (Ptr)
import GHC.Wasm.Prim (JSString (..), JSVal, fromJSString, toJSString)
import System.IO.Unsafe (unsafePerformIO)

import Prov.Adversary.Registry (runScenario, scenarios, findScenario)
import Prov.Adversary.Scenario
import Prov.Circuit.DSL (Circuit (..))
import Prov.Circuit.Netlist (GateCounts (..), countGates)
import Prov.Circuit.Provenance (provenanceCircuit)
import Prov.Circuit.Sha256 (Sha256Circuit, loadSha256Circuit)
import Prov.Crypto.Bignum (bytesToInteger, powMod)
import Prov.Crypto.Hash (messageDigest)
import Prov.Crypto.Random (systemRng)
import Prov.Garble.Garble (Scheme (..))
import Prov.OT (OTMode (..))
import Prov.Profile
import Prov.Protocol.Alice
import Prov.Protocol.Bob
import Prov.Protocol.Channel
import Prov.Protocol.Charlie (CharlieState (..), witness)
import Prov.Protocol.Messages
import Prov.Sig.Blind (blindValue)
import Prov.Sig.FDH (fdh, verifyDigest)
import Prov.Sig.Lamport (CharlieKey (..), CharlieSig (..), charlieRoot, pkValue, sigRoot)
import qualified Prov.Sig.Lamport as Lamport
import Prov.Sig.Merkle
import Prov.Sig.RSA
import Prov.Wire

main :: IO ()
main = pure ()

-- JavaScript glue -------------------------------------------------------------------

foreign import javascript unsafe "$1.byteLength"
  js_byteLength :: JSVal -> IO Int

-- Copy a Uint8Array into Haskell memory (a fresh view each time, because the
-- wasm memory buffer is replaced whenever memory grows).
foreign import javascript unsafe "new Uint8Array(__exports.memory.buffer, $2, $1.byteLength).set($1)"
  js_copyBytes :: JSVal -> Ptr Word8 -> IO ()

-- Call a JavaScript function with one string (progress and log callbacks).
foreign import javascript unsafe "$1($2)"
  js_call :: JSVal -> JSString -> IO ()

bytesFromJS :: JSVal -> IO ByteString
bytesFromJS v = do
  n <- js_byteLength v
  BI.create n (js_copyBytes v)

textFromJS :: JSString -> ByteString
textFromJS = TE.encodeUtf8 . T.pack . fromJSString

jsonToJS :: ToJSON a => a -> JSString
jsonToJS = toJSString . T.unpack . TE.decodeUtf8 . BL.toStrict . encode

parseArg :: FromJSON a => String -> JSString -> IO a
parseArg what s = either (\e -> fail (what <> ": " <> e)) pure (eitherDecodeStrict (textFromJS s))

-- | Run an export's body; any exception becomes @{"error": message}@.
guarded :: IO Value -> IO JSString
guarded body = do
  r <- try (body >>= evaluate)
  pure . jsonToJS $ case r of
    Right v -> v
    Left (e :: SomeException) -> object ["error" .= displayException e]

-- Global state ------------------------------------------------------------------------

data Session = Session
  { sProfile     :: Profile
  , sAlice       :: PrivateKey
  , sCharlie     :: CharlieFile
  , sKey         :: CharlieKey
  , sTree        :: MembershipPublic
  , sMemberIndex :: Int          -- ^ Charlie's @i_T@
  , sCircuit     :: Circuit      -- ^ the published C_{N,T}
  , sGates       :: GateCounts
  }

{-# NOINLINE shaRef #-}
shaRef :: IORef (Maybe Sha256Circuit)
shaRef = unsafePerformIO (newIORef Nothing)

{-# NOINLINE sessionRef #-}
sessionRef :: IORef (Maybe Session)
sessionRef = unsafePerformIO (newIORef Nothing)

getSha :: IO Sha256Circuit
getSha = readIORef shaRef >>= maybe (fail "the SHA-256 circuit is not loaded yet") pure

getSession :: IO Session
getSession = readIORef sessionRef >>= maybe (fail "no keys yet: generate or paste keys first") pure

-- | Check a key set and build its published circuit (spec §4).
openSession :: AlicePrivate -> CharlieFile -> MembershipPublic -> IO Session
openSession (AlicePrivate p sk) cf tree = do
  sha <- getSha
  let key = charlieKey cf
      check ok msg = unless ok (fail msg)
  check (profileName (cfProfile cf) == profileName p) "Alice's key and Charlie's state are for different profiles"
  check (length (cfLeaves cf) == 2 ^ charlieHeight p) "Charlie's state has the wrong number of leaves for its profile"
  check (cfNextLeaf cf >= 0) "Charlie's next_leaf is negative"
  check (mpHeight tree == memberHeight p) "the membership tree's height does not match the profile"
  check (treeRoot (buildTree (mpLeaves tree)) == mpRoot tree) "the membership tree's leaves do not hash to its root"
  idx <- maybe (fail "Charlie's root is not in the membership tree") pure (elemIndex (memberLeaf (charlieRoot key)) (mpLeaves tree))
  let circ = provenanceCircuit sha p (skPublic sk) (mpRoot tree)
  gates <- countGates circ
  pure (Session p sk cf key tree idx circ gates)

sessionInfo :: Session -> Value
sessionInfo s =
  object
    [ "summary" .= summary s
    , "keys" .= object ["alice_key" .= AlicePrivate p sk, "charlie" .= sCharlie s, "tree" .= sTree s]
    ]
  where
    p = sProfile s
    sk = sAlice s

summary :: Session -> Value
summary s =
  object
    [ "profile" .= profileName p
    , "k" .= rsaBits p
    , "n_bits" .= digestBits p
    , "N" .= hexInteger (modulusBytes pk) (pkN pk)
    , "e" .= pkE pk
    , "root_c" .= Hex (charlieRoot (sKey s))
    , "T" .= Hex (mpRoot (sTree s))
    , "epoch" .= mpEpoch (sTree s)
    , "member_index" .= sMemberIndex s
    , "member_slots" .= (2 ^ memberHeight p :: Int)
    , "leaves_used" .= cfNextLeaf (sCharlie s)
    , "leaves_total" .= (2 ^ charlieHeight p :: Int)
    , "bob_inputs" .= circInputs (sCircuit s)
    , "gates" .= object ["and" .= gcAnd g, "xor" .= gcXor g, "inv" .= gcInv g]
    , "table_bytes" .= tableBytes s
    ]
  where
    p = sProfile s
    pk = skPublic (sAlice s)
    g = sGates s

-- | Half-gates: 32 bytes per AND gate (spec §3.4).
tableBytes :: Session -> Int
tableBytes s = 32 * gcAnd (sGates s)

-- Exports: setup ---------------------------------------------------------------------

foreign export javascript "provLoadSha256" provLoadSha256 :: JSVal -> IO JSString

-- | Load @circuits/sha256.txt@ (its hash is checked).
provLoadSha256 :: JSVal -> IO JSString
provLoadSha256 bytes = guarded $ do
  src <- bytesFromJS bytes
  sha <- either fail pure (loadSha256Circuit src)
  writeIORef shaRef (Just sha)
  pure (object ["ok" .= True])

foreign export javascript "provNewKeys" provNewKeys :: JSString -> IO JSString

-- | Fresh keys for a profile: Alice's RSA key, one Charlie, and a membership
-- tree with Charlie in it (spec §4).
provNewKeys :: JSString -> IO JSString
provNewKeys name = guarded $ do
  p <- maybe (fail ("unknown profile " <> fromJSString name)) pure (profileByName (fromJSString name))
  sk <- generateKey systemRng (rsaBits p)
  seed <- systemRng 32
  let key = Lamport.charlieKeygen p seed
  tree <- buildMembershipTree systemRng (memberHeight p) [charlieRoot key]
  s <- openSession (AlicePrivate p sk) (CharlieFile p seed 0 (treeLeaves (ckTree key))) (membershipPublic 1 tree)
  writeIORef sessionRef (Just s)
  pure (sessionInfo s)

foreign export javascript "provUseKeys" provUseKeys :: JSString -> IO JSString

-- | Use pasted keys: @{"alice_key", "charlie", "tree"}@, the same JSON as the
-- CLI's files (@alice.key.json@, Charlie's state file, and the tree file).
provUseKeys :: JSString -> IO JSString
provUseKeys bundle = guarded $ do
  (a, c, t) <- either fail pure . parseEither parser =<< parseArg "keys" bundle
  s <- openSession a c t
  writeIORef sessionRef (Just s)
  pure (sessionInfo s)
  where
    parser = withObject "keys" $ \o -> (,,) <$> o .: "alice_key" <*> o .: "charlie" <*> o .: "tree"

foreign export javascript "provKeys" provKeys :: IO JSString

-- | The current keys (Charlie's counter included) and their summary.
provKeys :: IO JSString
provKeys = guarded (sessionInfo <$> getSession)

-- Exports: witnessing and issuance ----------------------------------------------------

foreign export javascript "provWitness" provWitness :: JSString -> JSString -> IO JSString

-- | Charlie witnesses an image from its @h_I@ and @f@ (hex), with the next
-- unused leaf (spec §5). The counter advances before the signature is returned.
provWitness :: JSString -> JSString -> IO JSString
provWitness hIHex fHex = guarded $ do
  s <- getSession
  hI <- hexArg "h_I" 32 hIHex
  f <- hexArg "f" 8 fHex
  let cf = sCharlie s
      st = CharlieState (sKey s) (cfNextLeaf cf) (sMemberIndex s) (authPath (buildTree (mpLeaves (sTree s))) (sMemberIndex s))
  (w, st') <- either fail pure (witness st hI f)
  writeIORef sessionRef (Just s {sCharlie = cf {cfNextLeaf = chNextLeaf st'}})
  pure
    ( object
        [ "witness" .= w
        , "leaves_used" .= chNextLeaf st'
        , "leaves_total" .= (2 ^ charlieHeight (sProfile s) :: Int)
        ]
    )

hexArg :: String -> Int -> JSString -> IO ByteString
hexArg what len s = do
  b <- either (\e -> fail (what <> ": " <> e)) pure (hexDecode (T.pack (fromJSString s)))
  when (B.length b /= len) $ fail (what <> " must be " <> show len <> " bytes")
  pure b

foreign export javascript "provIssue" provIssue :: JSString -> JSVal -> IO JSString

-- | One issuance (spec §7.2), half-gates and IKNP, with Alice and Bob as two
-- green threads. @onEvent@ receives JSON events as they happen:
--
-- * @{"t": "phase", "party", "phase"}@ when a party enters a phase;
-- * @{"t": "msg", "from", "to", "what", "bytes", "hex", "truncated"}@ for
--   every message except the individual table chunks;
-- * @{"t": "tables", "bytes", "total"}@ as Bob receives the tables (every 1%).
--
-- The answer has both parties' outcomes and Bob's local view of what the
-- circuit computes (spec §7.1), which only Bob can know.
provIssue :: JSString -> JSVal -> IO JSString
provIssue witnessJSON onEvent = guarded $ do
  s <- getSession
  w <- parseArg "witness" witnessJSON
  when (wProfile w /= profileName (sProfile s)) $ fail "the witness is for a different profile"
  let p = sProfile s
      sk = sAlice s
      pk = skPublic sk
      circ = sCircuit s
      total = tableBytes s
      emit :: [Pair] -> IO ()
      emit = js_call onEvent . jsonToJS . object
  alicePhase <- newIORef PhaseOT
  bobPhase <- newIORef PhaseOT
  lastPercent <- newIORef (-1 :: Int)
  chunks <- newIORef (0 :: Int)
  let progress :: String -> IORef Phase -> Progress
      progress who ref =
        Progress
          { onPhase = \ph -> do
              writeIORef ref ph
              emit ["t" .= ("phase" :: String), "party" .= who, "phase" .= phaseName ph]
          , onTableBytes = \n -> when (who == "bob") $ do
              let pct = n * 100 `div` max 1 total
              old <- readIORef lastPercent
              when (pct > old) $ do
                writeIORef lastPercent pct
                emit ["t" .= ("tables" :: String), "bytes" .= n, "total" .= total]
          }
      tap :: String -> String -> IORef Phase -> Channel -> Channel
      tap who other ref ch =
        ch
          { send = \m -> do
              ph <- readIORef ref
              case messageName who ph m of
                Nothing -> modifyIORef' chunks (+ 1)
                Just what -> do
                  n <- readIORef chunks
                  emit $
                    [ "t" .= ("msg" :: String), "from" .= who, "to" .= other, "what" .= what
                    , "bytes" .= B.length m, "hex" .= Hex (B.take previewBytes m)
                    , "truncated" .= (B.length m > previewBytes) ]
                      ++ ["chunks" .= n | what == "tables_end"]
              send ch m
          }
      aCfg = AliceConfig sk circ HalfGates Extension systemRng (progress "alice" alicePhase)
      bCfg = BobConfig p pk circ HalfGates Extension systemRng (progress "bob" bobPhase)
  (ra, rb) <-
    runParties
      (runAlice aCfg honestAlice . tap "alice" "bob" alicePhase)
      (runBob bCfg honestBob w . tap "bob" "alice" bobPhase)
  let len = modulusBytes pk
      failure e = object ["error" .= displayException e]
  pure $
    object
      [ "ok" .= (either (const False) (const True) ra && either (const False) (const True) rb)
      , "alice" .= either failure (\m' -> object ["m_blinded" .= hexInteger len m']) ra
      , "bob" .= either failure
          (\r -> object
              [ "sigma" .= hexInteger len (bobSignature r)
              , "m_blinded" .= hexInteger len (bobBlinded r)
              , "r" .= hexInteger len (bobFactor r)
              , "circuit" .= circuitView p pk (sTree s) w (bobFactor r)
              ])
          rb
      ]
  where
    previewBytes = 64

phaseName :: Phase -> String
phaseName ph = case ph of
  PhaseOT -> "ot"
  PhaseTables -> "tables"
  PhaseCommit -> "commit"
  PhaseCheck -> "check"
  PhaseOpen -> "open"
  PhaseSign -> "sign"
  PhaseDone -> "done"

-- | What a message is, from who sent it and the sender's phase (the message
-- order of "Prov.Protocol.Messages"). 'Nothing' for a table chunk.
messageName :: String -> Phase -> ByteString -> Maybe String
messageName who ph m = case (who, ph) of
  (_, PhaseOT) -> Just "ot"
  ("alice", PhaseTables) -> if B.null m then Just "tables_end" else Nothing
  ("alice", PhaseCheck) -> Just "seed"
  ("alice", PhaseSign) -> Just "s_prime"
  ("bob", PhaseCommit) -> Just "commitment"
  ("bob", PhaseOpen) -> Just "opening"
  _ -> Just "other"

-- | What the circuit computes from Bob's inputs (spec §7.1), recomputed by
-- Bob in the clear. For display only: Alice never sees these values.
circuitView :: Profile -> PublicKey -> MembershipPublic -> Witness -> Integer -> Value
circuitView p pk tree w r =
  object
    [ "a" .= map (Hex . pkValue) (csRevealed sig)
    , "root_c" .= fmap Hex rootC
    , "t_prime" .= fmap Hex t'
    , "v" .= (t' == Just (mpRoot tree))
    , "fdh" .= hexInteger len x
    , "y" .= hexInteger len (blindValue pk x r)
    ]
  where
    sig = wSig w
    m = wMessage w
    rootC = sigRoot p m sig
    t' = (\rc -> rootFromPath (memberLeaf rc) (wMemberIndex w) (wMemberPath w)) <$> rootC
    x = fdh (pkBits pk) m
    len = modulusBytes pk

-- Exports: verification -----------------------------------------------------------------

foreign export javascript "provCheck sync" provCheck :: JSString -> JSString -> JSString -> IO Bool

-- | Victor's signature check, @σ^e ≡ FDH(m)@ with @m@ rebuilt from @h_I@ and
-- @f@ (hex). Synchronous, for Python's verification loop. False on any
-- malformed input (a wrong geometry guess extracts garbage).
provCheck :: JSString -> JSString -> JSString -> IO Bool
provCheck hIHex fHex sigmaHex = do
  r <- try $ do
    s <- getSession
    let pk = skPublic (sAlice s)
    hI <- hexArg "h_I" 32 hIHex
    f <- hexArg "f" 8 fHex
    sigma <- hexArg "sigma" (modulusBytes pk) sigmaHex
    evaluate (verifyDigest pk (messageDigest (digestBits (sProfile s)) hI f) (bytesToInteger sigma))
  pure (either (\(_ :: SomeException) -> False) id r)

foreign export javascript "provSigDetails" provSigDetails :: JSString -> JSString -> JSString -> IO JSString

-- | The values behind a signature check, for display: @m@, @FDH(m)@, and
-- @σ^e mod N@.
provSigDetails :: JSString -> JSString -> JSString -> IO JSString
provSigDetails hIHex fHex sigmaHex = guarded $ do
  s <- getSession
  let pk = skPublic (sAlice s)
      len = modulusBytes pk
  hI <- hexArg "h_I" 32 hIHex
  f <- hexArg "f" 8 fHex
  sigma <- hexArg "sigma" len sigmaHex
  let m = messageDigest (digestBits (sProfile s)) hI f
      x = fdh (pkBits pk) m
      se = powMod (bytesToInteger sigma) (pkE pk) (pkN pk)
  pure (object ["m" .= Hex m, "fdh" .= hexInteger len x, "sigma_e" .= hexInteger len se, "valid" .= (se == x)])

-- Exports: adversary scenarios ------------------------------------------------------------

foreign export javascript "provScenarios" provScenarios :: IO JSString

-- | The protocol-level scenarios of "Prov.Adversary.Registry".
provScenarios :: IO JSString
provScenarios = guarded . pure . toJSON $
  [ object
      [ "id" .= scId sc
      , "party" .= show (scParty sc)
      , "title" .= scTitle sc
      , "description" .= scDescription sc
      , "goal" .= show (scGoal sc)
      , "expected" .= case scExpected sc of
          ExpectDefended -> "defended"
          KnownLimitation item -> "known limitation " <> item
      ]
  | sc <- scenarios
  ]

foreign export javascript "provRunScenario" provRunScenario :: JSString -> JSVal -> IO JSString

-- | Run one scenario on the deterministic @dev@ fixture, streaming its log
-- one line at a time to @onLine@.
provRunScenario :: JSString -> JSVal -> IO JSString
provRunScenario name onLine = guarded $ do
  sha <- getSha
  sc <- maybe (throwIO (userError ("unknown scenario " <> fromJSString name))) pure (findScenario (fromJSString name))
  (r, ok) <- runScenario (Env sha) (js_call onLine . toJSString) sc
  pure (object ["ok" .= ok, "result" .= resultSummary r])
