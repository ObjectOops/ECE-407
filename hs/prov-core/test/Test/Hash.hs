{-# LANGUAGE OverloadedStrings #-}

-- | Hashing: SHA-256 and HMAC known answers, tag framing, truncation.
module Test.Hash (tests) where

import qualified Data.ByteString as B
import Test.Tasty
import Test.Tasty.HUnit
import Test.Tasty.QuickCheck

import Prov.Crypto.Hash
import TestUtil (hex)

tests :: TestTree
tests =
  testGroup
    "Hash"
    [ testCase "SHA-256(\"abc\") (FIPS 180-2)" $
        sha256 "abc" @?= hex "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    , testCase "HMAC-SHA-256, RFC 4231 test case 2" $
        hmacSha256 "Jefe" "what do ya want for nothing?"
          @?= hex "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    , testCase "tags are the spec §3 bytes 0x00..0x0B" $
        map tagByte [minBound .. maxBound] @?= [0 .. 11]
    , testProperty "H(t || x) is SHA-256 of the tag byte followed by x" $ \(tagIx :: Int) bytes ->
        let t = toEnum (tagIx `mod` 12)
            x = B.pack bytes
         in hashTagged t x === sha256 (B.cons (tagByte t) x)
    , testProperty "hashTaggedParts equals hashing the concatenation" $ \parts ->
        let xs = map B.pack parts in hashTaggedParts TagCommit xs === hashTagged TagCommit (B.concat xs)
    , testProperty "incremental hashing equals one-shot hashing" $ \parts ->
        let xs = map B.pack parts
         in hashFinal (foldl hashUpdate (hashInit TagGarble) xs) === hashTagged TagGarble (B.concat xs)
    , testCase "truncBits keeps the most significant bits first" $ do
        truncBits 8 (B.pack [0xab, 0xcd]) @?= B.pack [0xab]
        truncBits 12 (B.pack [0xab, 0xcd]) @?= B.pack [0xab, 0xc0]
        truncBits 1 (B.pack [0x80]) @?= B.pack [0x80]
        truncBits 0 (B.pack [0xff]) @?= B.empty
    , testCase "m has n bits for each profile" $ do
        let hI = imageHash "pixels"
            f = B.replicate 8 7
        B.length (messageDigest 32 hI f) @?= 4
        B.length (messageDigest 128 hI f) @?= 16
        messageDigest 32 hI f @?= B.take 4 (hashTaggedParts TagMessage [hI, f])
    ]
