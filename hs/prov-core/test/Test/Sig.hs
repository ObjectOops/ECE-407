{-# LANGUAGE OverloadedStrings #-}

-- | Lamport, Merkle, RSA, FDH and blinding.
module Test.Sig (tests) where

import Data.Bits (complementBit)
import qualified Data.ByteString as B
import Data.Word (Word8)
import Test.Tasty
import Test.Tasty.HUnit
import Test.Tasty.QuickCheck

import Prov.Crypto.Bignum
import Prov.Crypto.Hash
import Prov.Crypto.Random
import Prov.Profile
import Prov.Sig.Blind
import Prov.Sig.FDH
import Prov.Sig.Lamport
import Prov.Sig.Merkle
import Prov.Sig.RSA

tests :: TestTree
tests = testGroup "Signatures" [merkleTests, lamportTests, rsaTests]

-- A dev key tree, built once (16 leaves).
devKey :: CharlieKey
devKey = charlieKeygen dev (sha256 "test charlie")

-- A dev message digest from arbitrary bytes.
devMessage :: [Word8] -> B.ByteString
devMessage ws = messageDigest (digestBits dev) (imageHash (B.pack ws)) (B.replicate 8 0)

leaf16 :: Int -> B.ByteString
leaf16 i = B.take 16 (sha256 (B.pack [fromIntegral i]))

merkleTests :: TestTree
merkleTests =
  testGroup
    "Merkle"
    [ testCase "every authentication path leads to the root (height 3)" $ do
        let t = buildTree (map leaf16 [0 .. 7])
        treeHeight t @?= 3
        mapM_ (\i -> rootFromPath (leaf16 i) i (authPath t i) @?= treeRoot t) [0 .. 7]
    , testCase "worked example in Prov.Sig.Merkle: index 2 of 4" $ do
        let ls = map leaf16 [0 .. 3]
            t = buildTree ls
        authPath t 2 @?= [ls !! 3, nodeHash (ls !! 0) (ls !! 1)]
        treeRoot t @?= nodeHash (nodeHash (ls !! 0) (ls !! 1)) (nodeHash (ls !! 2) (ls !! 3))
    , testCase "a path with the wrong index gives a different root" $ do
        let t = buildTree (map leaf16 [0 .. 7])
        assertBool "index 3 path at index 2" (rootFromPath (leaf16 3) 2 (authPath t 3) /= treeRoot t)
    , testCase "membership tree: real leaves first, dummies fill 2^h_T slots" $ do
        rng <- seededRng "membership"
        let roots = [charlieRoot devKey, leaf16 99]
        t <- buildMembershipTree rng (memberHeight dev) roots
        length (treeLeaves t) @?= 4
        take 2 (treeLeaves t) @?= map memberLeaf roots
        rootFromPath (memberLeaf (charlieRoot devKey)) 0 (authPath t 0) @?= treeRoot t
    ]

lamportTests :: TestTree
lamportTests =
  testGroup
    "Lamport (dev profile)"
    [ testCase "message bits are MSB first" $
        messageBits 10 (B.pack [0x80, 0x40]) @?= [True, False, False, False, False, False, False, False, False, True]
    , testProperty "sign then verify" $ \ws (NonNegative i') ->
        let i = i' `mod` 16
            m = devMessage ws
         in charlieVerify dev (charlieRoot devKey) m (charlieSign devKey i m)
    , testProperty "verification fails for any flipped message bit" $ \ws (NonNegative j') ->
        let m = devMessage ws
            j = j' `mod` digestBits dev
            m' = flipBit j m
         in not (charlieVerify dev (charlieRoot devKey) m' (charlieSign devKey 0 m))
    , testCase "tampering with any part of sigma_C fails" $ do
        let m = devMessage []
            sig = charlieSign devKey 7 m
            root = charlieRoot devKey
            bad s = assertBool "tampered signature must not verify" (not (charlieVerify dev root m s))
        assertBool "honest signature verifies" (charlieVerify dev root m sig)
        bad sig {csLeaf = 6}
        bad sig {csRevealed = flipFirst (csRevealed sig)}
        bad sig {csOthers = flipFirst (csOthers sig)}
        bad sig {csPath = flipFirst (csPath sig)}
        bad sig {csPath = drop 1 (csPath sig)}
    , testCase "pk = trunc_128 H(01 || sk) and the leaf hashes 2n public values" $ do
        let seed = ckSeed devKey
            sk = skValue seed 0 1 False
        B.length sk @?= 16
        pkValue sk @?= B.take 16 (hashTagged TagLamportPk sk)
        length (oneTimePublicKey dev seed 0) @?= digestBits dev
        treeLeaves (ckTree devKey) !! 0 @?= leafHash (oneTimePublicKey dev seed 0)
    ]
  where
    flipFirst (x : xs) = flipBit 0 x : xs
    flipFirst [] = []

-- Flip bit k (MSB-first numbering) of a byte string.
flipBit :: Int -> B.ByteString -> B.ByteString
flipBit k b = B.concat [B.take q b, B.singleton (complementBit (B.index b q) (7 - r)), B.drop (q + 1) b]
  where
    (q, r) = k `divMod` 8

rsaTests :: TestTree
rsaTests =
  testGroup
    "RSA-FDH and blinding"
    [ testCase "spec §10.4 toy example (N = 55, d = 27, FDH = 7, r = 2)" $ do
        let pk = PublicKey 55 3 6
            sk = PrivateKey pk 5 11 27
            blinded = blindValue pk 7 2
        blinded @?= 1
        signBlinded sk blinded @?= 1
        unblind pk 2 1 @?= Just 28
        powMod 28 3 55 @?= 7
    , testCase "keygen invariants (dev and poc)" $ do
        rng <- seededRng "keygen invariants"
        mapM_ (checkKey rng) [rsaBits dev, rsaBits poc]
    , testProperty "FDH has k - 1 bits, so it is below N" $ \ws ->
        let x = fdh 128 (devMessage ws) in x >= 0 .&&. bitLength x <= 127
    , testCase "FDH for poc uses two blocks" $ do
        let m = B.replicate 16 1
            two = hashTaggedParts TagFdh [m, B.singleton 0] <> hashTaggedParts TagFdh [m, B.singleton 1]
        fdh 512 m @?= bytesToInteger two `div` 2
    , withResource (seededRng "blind property" >>= \rng -> generateKey rng 128) (const (pure ())) $ \getKey ->
        testProperty "unblind (sign (blind m)) verifies, for random m and r" $ \ws -> ioProperty $ do
          sk <- getKey
          let pk = skPublic sk
              m = devMessage ws
          r <- sampleBlinding systemRng pk
          let s' = signBlinded sk (blindValue pk (fdh 128 m) r)
          pure (unblindChecked pk m r s' === Right (signDigest sk m))
    , testCase "a wrong s' is caught by Bob's check" $ do
        rng <- seededRng "wrong s'"
        sk <- generateKey rng 128
        let pk = skPublic sk
            m = devMessage []
        r <- sampleBlinding rng pk
        let s' = signBlinded sk (blindValue pk (fdh 128 m) r)
        assertBool "tampered s' rejected" (either (const True) (const False) (unblindChecked pk m r ((s' + 1) `mod` pkN pk)))
    , testCase "the product of two signatures verifies for neither message (spec §10.2)" $ do
        rng <- seededRng "product"
        sk <- generateKey rng 128
        let pk = skPublic sk
            m1 = devMessage [1]
            m2 = devMessage [2]
            prod = signDigest sk m1 * signDigest sk m2 `mod` pkN pk
        assertBool "sigma1 sigma2 on m1" (not (verifyDigest pk m1 prod))
        assertBool "sigma1 sigma2 on m2" (not (verifyDigest pk m2 prod))
        assertBool "but it does sign the product of the FDH values (no hash)" $
          rsaVerifyRaw pk (fdh 128 m1 * fdh 128 m2 `mod` pkN pk) prod
    ]
  where
    checkKey rng k = do
      sk <- generateKey rng k
      let PublicKey n e bits = skPublic sk
          p = skP sk
          q = skQ sk
      bits @?= k
      bitLength n @?= k
      n @?= p * q
      assertBool "p /= q" (p /= q)
      (p `mod` 3, q `mod` 3) @?= (2, 2)
      (e * skD sk) `mod` lcm (p - 1) (q - 1) @?= 1
      pOk <- isProbablePrime rng 40 p
      qOk <- isProbablePrime rng 40 q
      assertBool "p and q prime" (pOk && qOk)
