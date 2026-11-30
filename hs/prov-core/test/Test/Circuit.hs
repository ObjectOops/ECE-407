{-# LANGUAGE OverloadedStrings #-}

-- | Circuits: DSL arithmetic against 'Integer', constant folding, the
-- Bristol SHA-256 against @cryptohash-sha256@, netlist round trips, and the
-- issuance circuit C_{N,T} on valid and corrupted witnesses.
module Test.Circuit (tests) where

import qualified Data.ByteString as B
import Data.Bits (complementBit)
import Data.IORef
import qualified Data.Vector.Unboxed as VU
import Test.Tasty
import Test.Tasty.HUnit
import Test.Tasty.QuickCheck

import Prov.Circuit.Bristol
import Prov.Circuit.DSL
import Prov.Circuit.Eval
import Prov.Circuit.Netlist
import Prov.Circuit.Provenance
import Prov.Circuit.Sha256
import Prov.Crypto.Bignum (powMod)
import Prov.Crypto.Hash
import Prov.Profile (dev)
import Prov.Sig.Blind (blindValue)
import Prov.Sig.FDH (fdh)
import Prov.Sig.Lamport
import Prov.Sig.Merkle
import Prov.Sig.RSA
import Prov.TestVectors (Fixture (..), fixture)

tests :: Sha256Circuit -> TestTree
tests sha = testGroup "Circuits" [arithmetic, folding, shaTests sha, netlistTests sha, provenance sha]

-- Run a one- or two-argument function on LE integers and read an LE integer back.
evalInt1 :: Int -> ([Bit Bool] -> Build Bool [Bit Bool]) -> Integer -> IO Integer
evalInt1 w f a = bitsLEToInteger <$> evalBuild f (integerToBitsLE w a)

evalInt2 :: Int -> Int -> ([Bit Bool] -> [Bit Bool] -> Build Bool [Bit Bool]) -> Integer -> Integer -> IO Integer
evalInt2 wa wb f a b =
  bitsLEToInteger <$> evalBuild (\bs -> uncurry f (splitAt wa bs)) (integerToBitsLE wa a ++ integerToBitsLE wb b)

-- Count the AND gates that reach the backend.
andsOf :: Int -> (forall w. [Bit w] -> Build w [Bit w]) -> IO Int
andsOf nIn f = gcAnd <$> countGates (Circuit nIn 0 (\ins -> [] <$ f ins))

-- Arbitrary values below 2^w.
below :: Int -> Gen Integer
below w = choose (0, 2 ^ w - 1)

arithmetic :: TestTree
arithmetic =
  testGroup
    "DSL arithmetic (plaintext vs Integer)"
    [ testProperty "addBits" $ forAll (below 20) $ \a -> forAll (below 13) $ \b -> ioProperty $
        (=== a + b) <$> evalInt2 20 13 addBits a b
    , testProperty "subBits: difference mod 2^n and borrow" $ forAll (below 16) $ \a -> forAll (below 16) $ \b -> ioProperty $ do
        out <- evalBuild (\bs -> let (x, y) = splitAt 16 bs in (\(d, br) -> d ++ [br]) <$> subBits x y) (integerToBitsLE 16 a ++ integerToBitsLE 16 b)
        let (d, br) = splitAt 16 out
        pure (bitsLEToInteger d === (a - b) `mod` 2 ^ (16 :: Int) .&&. br === [a < b])
    , testProperty "mulBits" $ forAll (below 17) $ \a -> forAll (below 11) $ \b -> ioProperty $
        (=== a * b) <$> evalInt2 17 11 mulBits a b
    , testProperty "mulConst and mulConstLow" $ forAll (below 15) $ \a -> forAll (below 20) $ \c -> ioProperty $ do
        full <- evalInt1 15 (`mulConst` c) a
        low <- evalInt1 15 (\x -> mulConstLow 9 x c) a
        pure (full === a * c .&&. low === (a * c) `mod` 512)
    , testProperty "mux and muxN" $ \s a b -> ioProperty $ do
        out <- evalBuild (\bs -> case bs of [s', a', b'] -> (: []) <$> mux s' a' b'; _ -> pure []) [s, a, b]
        pure (out === [if s then a else b])
    , testProperty "equalConst and equalBits" $ forAll (below 10) $ \a -> forAll (below 10) $ \b -> ioProperty $ do
        e1 <- evalBuild (\x -> (: []) <$> equalConst x (integerToBitsLE 10 b)) (integerToBitsLE 10 a)
        e2 <- evalBuild (\bs -> (: []) <$> uncurry equalBits (splitAt 10 bs)) (integerToBitsLE 10 a ++ integerToBitsLE 10 b)
        pure (e1 === [a == b] .&&. e2 === [a == b])
    , testProperty "barrettReduce: z mod N for every z < 2^(2k) (k = 24)" $
        forAll (choose (2 ^ (23 :: Int), 2 ^ (24 :: Int) - 1)) $ \n -> forAll (below 48) $ \z -> ioProperty $
          (=== z `mod` n) <$> evalInt1 48 (barrettReduce n 24) z
    , testProperty "barrettReduce at the extremes (k = 24)" $
        forAll (elements [2 ^ (23 :: Int), 2 ^ (23 :: Int) + 1, 2 ^ (24 :: Int) - 1]) $ \n ->
          forAll (elements [0, n - 1, n, n * n - 1, 2 ^ (48 :: Int) - 1]) $ \z -> ioProperty $
            (=== z `mod` n) <$> evalInt1 48 (barrettReduce n 24) z
    , testCase "modMul with the dev key matches Integer arithmetic" $ do
        fx <- fixture dev
        let n = pkN (skPublic (fxAlice fx))
            a = fxR fx
            b = n - 1 - fxR fx
        got <- evalInt2 128 128 (modMul n 128) a b
        got @?= a * b `mod` n
    ]

folding :: TestTree
folding =
  testGroup
    "Constant folding (AND counts)"
    [ testCase "an n-bit adder costs n ANDs" $ andsOf 32 (\bs -> uncurry addBits (splitAt 16 bs)) >>= (@?= 16)
    , testCase "adding a constant zero costs nothing" $ andsOf 16 (\bs -> addBits bs (replicate 16 (Const False))) >>= (@?= 0)
    , testCase "multiplying by a constant costs about popcount(c) additions" $ do
        ands <- andsOf 16 (\bs -> mulConst bs 0x0101)
        assertBool ("mulConst by 0x0101 used " <> show ands <> " ANDs") (ands <= 2 * 17)
    , testCase "comparing n bits with a constant costs n - 1 ANDs" $ andsOf 8 (\bs -> (: []) <$> equalConst bs (replicate 8 True)) >>= (@?= 7)
    , testCase "AND with a constant never reaches the backend" $
        andsOf 1 (\bs -> concat <$> mapM (\a -> mapM (andB a) [Const True, Const False]) bs) >>= (@?= 0)
    ]

shaTests :: Sha256Circuit -> TestTree
shaTests sha =
  testGroup
    "SHA-256 circuit (Bristol, bit order fixed in Prov.Circuit.Sha256)"
    [ testCase "abc (one block)" $ shaBits "abc" >>= (@?= sha256 "abc")
    , testCase "empty message" $ shaBits "" >>= (@?= sha256 "")
    , testCase "padding boundaries: 55, 56, 63, 64 and 119 bytes (one to three blocks)" $
        mapM_ (\len -> let msg = B.replicate len 0x61 in shaBits msg >>= (@?= sha256 msg)) [55, 56, 63, 64, 119]
    , testProperty "random messages up to 150 bytes" $ \bytes -> ioProperty $ do
        let msg = B.pack (take 150 bytes)
        (=== sha256 msg) <$> shaBits msg
    , testCase "tagged hash H(02 || x) of a multi-block input" $ do
        let x = B.replicate 300 7
        out <- evalBuild (hashTaggedBits sha TagLamportLeaf) (bitsFromBytesBE x)
        bytesFromBitsBE out @?= hashTagged TagLamportLeaf x
    , testCase "one compression costs 22 573 ANDs, fewer with a constant state" $ do
        free <- andsOf 768 (\bs -> let (st, blk) = splitAt 256 bs in compressBits sha st blk)
        free @?= 22573
        withIV <- andsOf 512 (compressBits sha (constBytesBE ivBytes))
        assertBool ("with the IV: " <> show withIV) (withIV < 22573)
    , testCase "FDH in the circuit matches Prov.Sig.FDH (dev k = 128, poc k = 512)" $ do
        let m = B.pack [1, 2, 3, 4]
        mapM_
          (\k -> do
              out <- evalBuild (fdhBits sha k) (bitsFromBytesBE m)
              bitsLEToInteger out @?= fdh k m)
          [128, 512]
    ]
  where
    shaBits msg = bytesFromBitsBE <$> evalBuild (sha256Bits sha) (bitsFromBytesBE msg)

netlistTests :: Sha256Circuit -> TestTree
netlistTests sha =
  testGroup
    "Netlist"
    [ testCase "emitted netlist parses back and evaluates the same (modMul, k = 16)" $ do
        let n = 0xc35b
            c = Circuit 32 16 (\bs -> uncurry (modMul n 16) (splitAt 16 bs))
        roundTrip c [[x, y] | (x, y) <- [(0, 0), (1, 1), (0xffff, 0xffff), (0x1234, 0xabcd), (n - 1, 2)]] 16
    , testCase "emitted netlist parses back and evaluates the same (one SHA-256 block)" $ do
        let c = Circuit 64 256 (\bs -> sha256Bits sha bs)
        roundTripBits c (bitsFromBytesBE "abcdefgh")
    , testCase "constant outputs become EQ lines" $ do
        let c = Circuit 1 2 (\bs -> pure (bs ++ [Const True]))
        roundTripBits c [False]
    , testCase "countGates agrees with the emitted header" $ do
        let c = Circuit 32 16 (\bs -> uncurry (modMul 0xc35b 16) (splitAt 16 bs))
        (_, counts) <- netlistHash c
        text <- emitText c
        case parseBristol text of
          Left err -> assertFailure err
          Right br -> VU.length (brOps br) @?= totalGates counts + 16
    ]
  where
    emitText c = do
      ref <- newIORef []
      _ <- emitNetlist c (\chunk -> modifyIORef' ref (chunk :))
      B.concat . reverse <$> readIORef ref
    roundTrip c inputs w = mapM_ (\xs -> roundTripBits c (concatMap (integerToBitsLE w) xs)) inputs
    roundTripBits c ins = do
      text <- emitText c
      case parseBristol text of
        Left err -> assertFailure err
        Right br -> do
          viaNetlist <- evalBuild (runBristol br) ins
          direct <- evalCircuit c ins
          viaNetlist @?= direct

provenance :: Sha256Circuit -> TestTree
provenance sha =
  withResource (fixture dev) (const (pure ())) $ \getFx ->
    testGroup
      "Issuance circuit C_{N,T} (dev)"
      [ testCase "valid witness: v = 1 and y = FDH(m) r^3 mod N" $ do
          fx <- getFx
          out <- run fx (validInputs fx (fxR fx))
          out @?= (True, blindValue (pk fx) (fdh 128 (fxMessage fx)) (fxR fx))
      , testCase "another r (including r >= N) gives the matching blinded value" $ do
          fx <- getFx
          let n = pkN (pk fx)
          mapM_
            (\r -> run fx (validInputs fx r) >>= (@?= (True, fdh 128 (fxMessage fx) * powMod r 3 n `mod` n)))
            [1, 2, n - 1, 2 ^ (128 :: Int) - 1]
      , testCase "no witness: random s_j, q_j gives (0, 0)" $ do
          fx <- getFx
          let sig = fxCharlieSig fx
              junk i = B.take 16 (sha256 (B.pack [fromIntegral i]))
          rejected fx (fxMessage fx) sig {csRevealed = map junk [1 .. 32 :: Int], csOthers = map junk [33 .. 64 :: Int]} 0
      , testCase "valid sigma_C on m, but a different m* fed to the circuit, gives (0, 0)" $ do
          fx <- getFx
          rejected fx (flipBit0 (fxMessage fx)) (fxCharlieSig fx) 0
      , testCase "one wrong revealed secret, or a wrong leaf index, gives (0, 0)" $ do
          fx <- getFx
          let sig = fxCharlieSig fx
          rejected fx (fxMessage fx) sig {csRevealed = flipFirst (csRevealed sig)} 0
          rejected fx (fxMessage fx) sig {csLeaf = 4} 0
          rejected fx (fxMessage fx) sig {csPath = flipFirst (csPath sig)} 0
      , testCase "a self-made Charlie key that is not in T gives (0, 0)" $ do
          fx <- getFx
          let fake = charlieKeygen dev (sha256 "self-made")
          rejected' fx (fxMessage fx) (charlieSign fake 0 (fxMessage fx)) 0 (authPath (fxMembership fx) 0)
      , testCase "the wrong membership slot gives (0, 0)" $ do
          fx <- getFx
          rejected' fx (fxMessage fx) (fxCharlieSig fx) 1 (authPath (fxMembership fx) 1)
      , testCase "input and output sizes match spec §7.1 and §13.1 (dev)" $ do
          fx <- getFx
          let c = circuit fx
          circInputs c @?= 9126
          circOutputs c @?= 129
      ]
  where
    pk = skPublic . fxAlice
    circuit fx = provenanceCircuit sha dev (pk fx) (treeRoot (fxMembership fx))
    run fx ins = decodeOutput <$> evalCircuit (circuit fx) ins
    validInputs fx r = bobInputBits dev (fxMessage fx) (fxCharlieSig fx) 0 (authPath (fxMembership fx) 0) r
    rejected fx m sig iT = rejected' fx m sig iT (authPath (fxMembership fx) iT)
    rejected' fx m sig iT path = run fx (bobInputBits dev m sig iT path (fxR fx)) >>= (@?= (False, 0))
    flipFirst (x : xs) = flipBit0 x : xs
    flipFirst [] = []
    flipBit0 b = B.cons (complementBit (B.head b) 7) (B.tail b)
