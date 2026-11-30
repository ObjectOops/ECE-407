{-# LANGUAGE OverloadedStrings #-}

-- | Garbling: garbled evaluation equals plaintext evaluation, for both
-- schemes; regeneration from the seed is byte-identical; tampering and
-- malformed streams are detected.
module Test.Garble (tests) where

import qualified Data.ByteString as B
import Data.IORef
import Data.Word (Word8)
import Test.Tasty
import Test.Tasty.HUnit
import Test.Tasty.QuickCheck

import Prov.Circuit.DSL
import Prov.Circuit.Eval
import Prov.Circuit.Netlist (countGates, gcAnd)
import Prov.Circuit.Provenance
import Prov.Circuit.Sha256
import Prov.Crypto.Hash (sha256)
import Prov.Garble.Evaluate
import Prov.Garble.Garble
import Prov.Garble.Labels
import Prov.Profile (dev)
import Prov.Sig.Blind (blindValue)
import Prov.Sig.FDH (fdh)
import Prov.Sig.Merkle (authPath, treeRoot)
import Prov.Sig.RSA
import Prov.TestVectors (Fixture (..), fixture)

-- | Garble into a list of chunks.
garbleToChunks :: Scheme -> B.ByteString -> Circuit -> IO (Garbling, [B.ByteString])
garbleToChunks scheme seed c = do
  ref <- newIORef []
  g <- garble scheme seed c (\chunk -> modifyIORef' ref (chunk :))
  chunks <- reverse <$> readIORef ref
  pure (g, chunks)

-- | A source that hands out the given chunks, then empty strings.
sourceOf :: [B.ByteString] -> IO (IO B.ByteString)
sourceOf chunks = do
  ref <- newIORef chunks
  pure $ atomicModifyIORef' ref $ \cs -> case cs of
    (x : xs) -> (xs, x)
    [] -> ([], B.empty)

-- | The labels Bob would obtain by OT for his input bits.
chosenLabels :: Garbling -> [Bool] -> [Label]
chosenLabels g = zipWith (\w0 b -> if b then xorL w0 (gDelta g) else w0) (gInputs g)

-- | Garble, evaluate on the given bits, decode. Also checks the stream hashes agree.
garbledRun :: Scheme -> B.ByteString -> Circuit -> [Bool] -> IO (Maybe [Bool])
garbledRun scheme seed c bits = do
  (g, chunks) <- garbleToChunks scheme seed c
  src <- sourceOf chunks
  e <- evaluate scheme c (chosenLabels g bits) src
  assertBool "stream well-formed" (eWellFormed e)
  eTableHash e @?= gTableHash g
  pure (decodeOutputs (gDelta g) (gOutputs g) (eOutputs e))

matchesPlain :: Scheme -> Circuit -> [Bool] -> Word8 -> Property
matchesPlain scheme c bits s = ioProperty $ do
  plain <- evalCircuit c bits
  garbled <- garbledRun scheme (B.pack [s, 1, 2, 3]) c bits
  pure (garbled === Just plain)

bitsOf :: Int -> Gen [Bool]
bitsOf n = vectorOf n arbitrary

smallCircuits :: [(String, Circuit)]
smallCircuits =
  [ ("16-bit adder", Circuit 32 17 (\bs -> uncurry addBits (splitAt 16 bs)))
  , ("16-bit modMul by a constant N", Circuit 32 16 (\bs -> uncurry (modMul 0xc35b 16) (splitAt 16 bs)))
  , ("mux, NOT and constants", Circuit 3 4 (\bs -> case bs of
        [s, a, b] -> do { m <- mux s a b; n <- notB m; x <- andB n (Const True); pure [m, n, x, Const True] }
        _ -> pure []))
  ]

tests :: Sha256Circuit -> TestTree
tests sha =
  testGroup
    "Garbling"
    [ testGroup "labels"
        [ testProperty "Δ has permute bit 1, so W0 and W1 have different permute bits" $ \s ->
            let seed = B.pack s
             in permuteBit (deltaOf seed) .&&. (permuteBit (labelAt seed 3) =/= permuteBit (xorL (labelAt seed 3) (deltaOf seed)))
        , testProperty "labelBytes / labelFromBytes round trip" $ \hi lo ->
            labelFromBytes (labelBytes (Label hi lo)) === Label hi lo
        ]
    , testGroup
        "garbled = plaintext"
        ( [ testProperty (show scheme <> ": " <> name) $ forAll (bitsOf (circInputs c)) $ \bits s -> matchesPlain scheme c bits s
          | scheme <- [PointPermute, HalfGates]
          , (name, c) <- smallCircuits
          ]
            ++ [ testCase (show scheme <> ": one SHA-256 block") $ do
                   let c = Circuit 64 256 (sha256Bits sha)
                       msg = "garbling"
                   out <- garbledRun scheme "seed" c (bitsFromBytesBE msg)
                   fmap bytesFromBitsBE out @?= Just (sha256 msg)
               | scheme <- [PointPermute, HalfGates]
               ]
        )
    , testGroup "determinism and stream"
        [ testCase "same seed: identical tables; other seed: different tables" $ do
            let c = Circuit 64 256 (sha256Bits sha)
            (g1, ch1) <- garbleToChunks HalfGates "seed A" c
            (g2, ch2) <- garbleToChunks HalfGates "seed A" c
            (g3, _) <- garbleToChunks HalfGates "seed B" c
            B.concat ch1 @?= B.concat ch2
            gTableHash g1 @?= gTableHash g2
            assertBool "different seeds give different tables" (gTableHash g1 /= gTableHash g3)
        , testCase "table size: 64 or 32 bytes per AND gate" $ do
            let c = Circuit 64 256 (sha256Bits sha)
            ands <- gcAnd <$> countGates c
            mapM_
              (\scheme -> do
                  (g, chunks) <- garbleToChunks scheme "s" c
                  gAndGates g @?= ands
                  sum (map B.length chunks) @?= tableBytes scheme * ands)
              [PointPermute, HalfGates]
        , testCase "a flipped table byte breaks decoding and changes the received hash" $ do
            let c = Circuit 64 256 (sha256Bits sha)
            (g, chunks) <- garbleToChunks HalfGates "s" c
            let flipped = case chunks of
                  (x : xs) -> B.cons (B.head x + 1) (B.tail x) : xs
                  [] -> []
            src <- sourceOf flipped
            e <- evaluate HalfGates c (chosenLabels g (bitsFromBytesBE "abcdefgh")) src
            assertBool "hash differs" (eTableHash e /= gTableHash g)
            decodeOutputs (gDelta g) (gOutputs g) (eOutputs e) @?= Nothing
        , testCase "a truncated or overlong stream is reported, without failing" $ do
            let c = Circuit 64 256 (sha256Bits sha)
                ins g = chosenLabels g (replicate 64 False)
            (g, chunks) <- garbleToChunks HalfGates "s" c
            short <- sourceOf [B.take 100 (B.concat chunks)]
            e1 <- evaluate HalfGates c (ins g) short
            eWellFormed e1 @?= False
            long <- sourceOf (chunks ++ ["extra"])
            e2 <- evaluate HalfGates c (ins g) long
            eWellFormed e2 @?= False
        , testCase "an input label that is neither W0 nor W1 does not decode" $ do
            let c = Circuit 64 256 (sha256Bits sha)
            (g, chunks) <- garbleToChunks HalfGates "s" c
            src <- sourceOf chunks
            let bad = case chosenLabels g (replicate 64 True) of
                  (l : ls) -> xorL l (Label 0 2) : ls
                  [] -> []
            e <- evaluate HalfGates c bad src
            decodeOutputs (gDelta g) (gOutputs g) (eOutputs e) @?= Nothing
        ]
    , testCase "C_{N,T} (dev), half-gates: garbled evaluation gives (1, FDH(m) r^3 mod N)" $ do
        fx <- fixture dev
        let pk = skPublic (fxAlice fx)
            c = provenanceCircuit sha dev pk (treeRoot (fxMembership fx))
            bits = bobInputBits dev (fxMessage fx) (fxCharlieSig fx) 0 (authPath (fxMembership fx) 0) (fxR fx)
        out <- garbledRun HalfGates (sha256 "alice seed") c bits
        fmap decodeOutput out @?= Just (True, blindValue pk (fdh 128 (fxMessage fx)) (fxR fx))
    ]
