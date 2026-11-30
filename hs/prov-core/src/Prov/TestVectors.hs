{-# LANGUAGE OverloadedStrings #-}

-- | Known-answer test vectors, generated deterministically from fixed seeds.
--
-- @prov testvectors@ writes them to @testvectors/@. The Haskell test suites
-- (native and wasm) regenerate them and compare with the committed files,
-- and the Python tests recompute the hash-based values independently with
-- @hashlib@. A change to any primitive therefore shows up as a vector
-- mismatch on every target.
--
-- All randomness comes from 'seededRng' with seeds that are plain ASCII
-- labels, so anyone can reproduce the files. These keys are __test keys__:
-- never use them for anything else.
--
-- The fixtures fit together: the message @m@, Charlie's key, the membership
-- tree (Charlie at index 0), Alice's key and Bob's @r@ form one complete,
-- valid issuance witness, which @circuit.dev.json@ evaluates.
module Prov.TestVectors
  ( testVectors
    -- * Fixtures (also used by tests)
  , Fixture (..)
  , fixture
  ) where

import Data.Aeson
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import qualified Data.ByteString.Char8 as BC

import Prov.Circuit.DSL (Circuit (..))
import Prov.Circuit.Eval (evalCircuit)
import Prov.Circuit.Netlist
import Prov.Circuit.Provenance
import Prov.Circuit.Sha256 (Sha256Circuit)
import Prov.Crypto.Hash
import Prov.Crypto.Random
import Prov.Profile
import Prov.Sig.Blind
import Prov.Sig.FDH
import Prov.Sig.Lamport
import Prov.Sig.Merkle
import Prov.Sig.RSA
import Prov.Wire

-- | Every vector file, as (file name under @testvectors/@, contents). Needs
-- the parsed SHA-256 circuit for @circuit.dev.json@.
testVectors :: Sha256Circuit -> IO [(FilePath, Value)]
testVectors sha = do
  fDev <- fixture dev
  fPoc <- fixture poc
  circ <- circuitVector sha fDev
  pure
    [ ("hash.json", hashVector)
    , ("lamport.dev.json", lamportVector fDev)
    , ("membership.dev.json", membershipVector fDev)
    , ("rsa.dev.json", rsaVector fDev)
    , ("rsa.poc.json", rsaVector fPoc)
    , ("circuit.dev.json", circ)
    ]

seedFor :: String -> ByteString
seedFor label = sha256 (BC.pack ("prov test vectors: " <> label))

-- | One consistent set of keys and a witness for a profile.
data Fixture = Fixture
  { fxProfile     :: Profile
  , fxCharlie     :: CharlieKey
  , fxMessage     :: ByteString   -- ^ @m@
  , fxCharlieSig  :: CharlieSig   -- ^ @σ_C@ on @m@, leaf 5
  , fxOtherRoot   :: ByteString   -- ^ a second (fake) Charlie root
  , fxMembership  :: MerkleTree   -- ^ Charlie at index 0, the other root at 1
  , fxAlice       :: PrivateKey
  , fxR           :: Integer      -- ^ Bob's blinding factor
  }

fixture :: Profile -> IO Fixture
fixture p = do
  let charlie = charlieKeygen p (seedFor ("charlie " <> profileName p))
      m = messageDigest (digestBits p) (imageHash "example") (B.replicate 8 0x5a)
      other = B.take lambdaBytes (seedFor "another charlie root")
  memberRng <- seededRng (seedFor ("membership " <> profileName p))
  tree <- buildMembershipTree memberRng (memberHeight p) [charlieRoot charlie, other]
  rsaRng <- seededRng (seedFor ("rsa " <> profileName p))
  sk <- generateKey rsaRng (rsaBits p)
  r <- sampleBlinding rsaRng (skPublic sk)
  pure (Fixture p charlie m (charlieSign charlie 5 m) other tree sk r)

-- | Tagged hashes, HMAC, @h_I@ and @m@.
hashVector :: Value
hashVector =
  object
    [ "description" .= ("H(t || x) for every spec §3 tag, HMAC-SHA-256, h_I and m (spec §3.5)" :: String)
    , "tagged" .= [ object ["tag" .= fromEnum t, "input" .= Hex x, "output" .= Hex (hashTagged t x)]
                  | t <- [minBound .. maxBound :: Tag], x <- ["", "abc"] ]
    , "hmac" .= [ object ["key" .= Hex k, "message" .= Hex msg, "output" .= Hex (hmacSha256 k msg)]
                | (k, msg) <- [("Jefe", "what do ya want for nothing?"), (seedFor "hmac key", "")] ]
    , "image_hash" .= [ object ["canonical_pixels" .= Hex px, "h_i" .= Hex (imageHash px)] | px <- [pixels1x1, pixels2x1] ]
    , "message_digest" .= [ object [ "profile" .= profileName p, "n" .= digestBits p
                                   , "h_i" .= Hex hI, "f" .= Hex f, "m" .= Hex (messageDigest (digestBits p) hI f) ]
                          | p <- allProfiles, let hI = imageHash pixels2x1, let f = B.pack [0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3] ]
    ]
  where
    -- "PXL1" ‖ u32 width ‖ u32 height ‖ u8 channels ‖ RGB (spec §3.5)
    pixels1x1 = "PXL1" <> B.pack [0, 0, 0, 1, 0, 0, 0, 1, 3, 255, 0, 0]
    pixels2x1 = "PXL1" <> B.pack [0, 0, 0, 2, 0, 0, 0, 1, 3, 1, 2, 3, 4, 5, 6]

-- | Charlie's key tree and one signature.
lamportVector :: Fixture -> Value
lamportVector fx =
  object
    [ "profile" .= profileName p
    , "seed" .= Hex seed
    , "secrets" .= [ object ["leaf" .= i, "j" .= j, "b" .= fromEnum b, "sk" .= Hex sk, "pk" .= Hex (pkValue sk)]
                   | (i, j, b) <- [(0, 1, False), (0, 1, True), (3, digestBits p, True)], let sk = skValue seed i j b ]
    , "leaves" .= map Hex (treeLeaves (ckTree key))
    , "root" .= Hex (charlieRoot key)
    , "signature" .= object ["m" .= Hex (fxMessage fx), "sigma_c" .= fxCharlieSig fx]
    ]
  where
    p = fxProfile fx
    key = fxCharlie fx
    seed = ckSeed key

-- | Alice's membership tree with two real Charlies.
membershipVector :: Fixture -> Value
membershipVector fx =
  object
    [ "profile" .= profileName (fxProfile fx)
    , "charlie_roots" .= map Hex roots
    , "tree" .= membershipPublic 0 tree
    , "paths" .= [object ["index" .= i, "path" .= map Hex (authPath tree i)] | i <- [0 .. length roots - 1]]
    ]
  where
    roots = [charlieRoot (fxCharlie fx), fxOtherRoot fx]
    tree = fxMembership fx

-- | RSA key, FDH, a signature, and one blind/unblind round.
rsaVector :: Fixture -> Value
rsaVector fx =
  object
    [ "profile" .= profileName (fxProfile fx)
    , "public_key" .= pk
    , "p" .= hexInteger (len `div` 2) (skP sk)
    , "q" .= hexInteger (len `div` 2) (skQ sk)
    , "d" .= hexInteger len (skD sk)
    , "m" .= Hex m
    , "fdh" .= hexInteger len x
    , "sigma" .= hexInteger len (signDigest sk m)
    , "blinding" .= object
        [ "r" .= hexInteger len r
        , "blinded" .= hexInteger len blinded
        , "blind_signature" .= hexInteger len s'
        , "unblinded" .= hexInteger len sigma
        ]
    ]
  where
    sk = fxAlice fx
    pk = skPublic sk
    len = modulusBytes pk
    m = fxMessage fx
    r = fxR fx
    x = fdh (pkBits pk) m
    blinded = blindValue pk x r
    s' = signBlinded sk blinded
    sigma = maybe (error "rsaVector: r not invertible") id (unblind pk r s')

-- | The issuance circuit C_{N,T}: its size, its netlist hash, and its
-- output on the fixture's valid witness (which must be @(1, m')@ with the
-- blinded value of @rsa.<profile>.json@).
circuitVector :: Sha256Circuit -> Fixture -> IO Value
circuitVector sha fx = do
  let p = fxProfile fx
      pk = skPublic (fxAlice fx)
      t = treeRoot (fxMembership fx)
      circuit = provenanceCircuit sha p pk t
      inputs = bobInputBits p (fxMessage fx) (fxCharlieSig fx) 0 (authPath (fxMembership fx) 0) (fxR fx)
  (h, counts) <- netlistHash circuit
  (v, y) <- decodeOutput <$> evalCircuit circuit inputs
  pure $
    object
      [ "profile" .= profileName p
      , "description" .= ("C_{N,T} (spec §7.1) for the keys of rsa.dev.json and the tree of membership.dev.json" :: String)
      , "n" .= hexInteger (modulusBytes pk) (pkN pk)
      , "t" .= Hex t
      , "inputs" .= circInputs circuit
      , "outputs" .= circOutputs circuit
      , "gates" .= object ["and" .= gcAnd counts, "xor" .= gcXor counts, "inv" .= gcInv counts]
      , "netlist_sha256" .= Hex h
      , "evaluation" .= object
          [ "witness" .= ("m and sigma_C of lamport.dev.json, member index 0 of membership.dev.json, r of rsa.dev.json" :: String)
          , "v" .= v
          , "y" .= hexInteger (modulusBytes pk) y
          ]
      ]
