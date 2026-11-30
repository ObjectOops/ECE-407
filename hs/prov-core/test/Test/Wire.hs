{-# LANGUAGE OverloadedStrings #-}

-- | JSON encodings round-trip, and decode what the vectors contain.
module Test.Wire (tests) where

import Data.Aeson
import Data.Aeson.Types (parseEither)
import qualified Data.ByteString as B
import Test.Tasty
import Test.Tasty.HUnit

import Prov.Crypto.Hash (imageHash, messageDigest, sha256)
import Prov.Profile
import Prov.Sig.Lamport
import Prov.Sig.Merkle (buildTree)
import Prov.Sig.RSA (PublicKey (..))
import Prov.Wire
import TestUtil (readRepoJSON)

roundTrip :: (Eq a, Show a, ToJSON a, FromJSON a) => a -> Assertion
roundTrip x = eitherDecode (encode x) @?= Right x

tests :: TestTree
tests =
  testGroup
    "Wire (JSON)"
    [ testCase "Hex is lowercase and round-trips" $ do
        encode (Hex (B.pack [0xab, 0x01])) @?= "\"ab01\""
        eitherDecode "\"AB01\"" @?= Right (Hex (B.pack [0xab, 0x01]))
    , testCase "public key: N is fixed-width hex" $ do
        let pk = PublicKey 0x0102 3 128
        roundTrip pk
        toJSON pk @?= object ["k" .= (128 :: Int), "n" .= ("00000000000000000000000000000102" :: String), "e" .= (3 :: Int)]
    , testCase "witness, membership tree and sidecar round-trip" $ do
        let key = charlieKeygen dev (sha256 "wire")
            hI = imageHash "img"
            f = B.replicate 8 1
            m = messageDigest (digestBits dev) hI f
        roundTrip (Witness "dev" hI f m (charlieSign key 3 m) 1 [B.replicate 16 9, B.replicate 16 8])
        roundTrip (membershipPublic 4 (buildTree (replicate 4 (B.replicate 16 0))))
        roundTrip (Sidecar sidecarSinglePass f (B.replicate 16 7))
        roundTrip (AlicePublic "dev" (PublicKey 0x0102 3 128))
        roundTrip (IssuedSignature "dev" m (B.replicate 16 3))
    , testCase "sigma_C in lamport.dev.json decodes and verifies" $ do
        v <- readRepoJSON "testvectors/lamport.dev.json"
        let parsed = flip parseEither v $ withObject "vector" $ \o -> do
              sigObj <- o .: "signature"
              (,,) <$> (unHex <$> o .: "root") <*> (unHex <$> sigObj .: "m") <*> sigObj .: "sigma_c"
        case parsed of
          Left err -> assertFailure err
          Right (root, m, sig) -> assertBool "verifies" (charlieVerify dev root m sig)
    ]
