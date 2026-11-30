{-# LANGUAGE OverloadedStrings #-}

-- | Known-answer test vectors for the M1 primitives, generated
-- deterministically from fixed seeds.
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
module Prov.TestVectors
  ( testVectors
  ) where

import Data.Aeson
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import qualified Data.ByteString.Char8 as BC

import Prov.Crypto.Hash
import Prov.Crypto.Random
import Prov.Profile
import Prov.Sig.Blind
import Prov.Sig.FDH
import Prov.Sig.Lamport
import Prov.Sig.Merkle
import Prov.Sig.RSA
import Prov.Wire

-- | Every vector file, as (file name under @testvectors/@, contents).
testVectors :: IO [(FilePath, Value)]
testVectors = do
  rsaDev <- rsaVector dev
  rsaPoc <- rsaVector poc
  member <- membershipVector dev
  pure
    [ ("hash.json", hashVector)
    , ("lamport.dev.json", lamportVector dev)
    , ("membership.dev.json", member)
    , ("rsa.dev.json", rsaDev)
    , ("rsa.poc.json", rsaPoc)
    ]

seedFor :: String -> ByteString
seedFor label = sha256 (BC.pack ("prov test vectors: " <> label))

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
lamportVector :: Profile -> Value
lamportVector p =
  object
    [ "profile" .= profileName p
    , "seed" .= Hex seed
    , "secrets" .= [ object ["leaf" .= i, "j" .= j, "b" .= fromEnum b, "sk" .= Hex sk, "pk" .= Hex (pkValue sk)]
                   | (i, j, b) <- [(0, 1, False), (0, 1, True), (3, digestBits p, True)], let sk = skValue seed i j b ]
    , "leaves" .= map Hex (treeLeaves (ckTree key))
    , "root" .= Hex (charlieRoot key)
    , "signature" .= object ["m" .= Hex m, "sigma_c" .= charlieSign key 5 m]
    ]
  where
    seed = seedFor ("charlie " <> profileName p)
    key = charlieKeygen p seed
    m = messageDigest (digestBits p) (imageHash "example") (B.replicate 8 0x5a)

-- | Alice's membership tree with two real Charlies.
membershipVector :: Profile -> IO Value
membershipVector p = do
  rng <- seededRng (seedFor ("membership " <> profileName p))
  let roots = [charlieRoot (charlieKeygen p (seedFor ("charlie " <> profileName p))), B.take lambdaBytes (seedFor "another charlie root")]
  tree <- buildMembershipTree rng (memberHeight p) roots
  pure $
    object
      [ "profile" .= profileName p
      , "charlie_roots" .= map Hex roots
      , "tree" .= membershipPublic 0 tree
      , "paths" .= [object ["index" .= i, "path" .= map Hex (authPath tree i)] | i <- [0 .. length roots - 1]]
      ]

-- | RSA key, FDH, a signature, and one blind/unblind round.
rsaVector :: Profile -> IO Value
rsaVector p = do
  let k = rsaBits p
  rng <- seededRng (seedFor ("rsa " <> profileName p))
  sk <- generateKey rng k
  let pk = skPublic sk
      len = modulusBytes pk
      m = messageDigest (digestBits p) (imageHash "example") (B.replicate 8 0x5a)
      x = fdh k m
  r <- sampleBlinding rng pk
  let blinded = blindValue pk x r
      s' = signBlinded sk blinded
      sigma = maybe (error "rsaVector: r not invertible") id (unblind pk r s')
  pure $
    object
      [ "profile" .= profileName p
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
