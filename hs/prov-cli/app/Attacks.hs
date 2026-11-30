-- | @prov attack@: list and run the adversary scenarios of @prov-adversary@
-- (implementation notes §7). Both parties run in this process over the
-- in-memory channel, on the deterministic @dev@ test fixture.
module Attacks
  ( attackList
  , attackRun
  ) where

import Control.Monad (forM, unless, when)
import System.Exit (exitFailure)
import System.IO
import Text.Printf (printf)

import Prov.Adversary.Registry
import Prov.Adversary.Scenario
import Prov.Circuit.Sha256 (Sha256Circuit)

attackList :: IO ()
attackList =
  mapM_
    (\sc -> printf "%-26s %-7s %-12s %s\n" (scId sc) (show (scParty sc)) (show (scGoal sc)) (scTitle sc <> expectation (scExpected sc)))
    scenarios
  where
    expectation ExpectDefended = ""
    expectation (KnownLimitation item) = " (known limitation " <> item <> ")"

attackRun :: Sha256Circuit -> Bool -> [String] -> IO ()
attackRun sha allOf ids = do
  when (not allOf && null ids) $ hPutStrLn stderr "give scenario ids, or --all (see: prov attack list)" >> exitFailure
  chosen <-
    if allOf
      then pure scenarios
      else forM ids $ \i -> maybe (hPutStrLn stderr ("unknown scenario " <> i) >> exitFailure) pure (findScenario i)
  hSetBuffering stdout LineBuffering
  oks <- forM chosen $ \sc -> do
    (_, ok) <- runScenario (Env sha) putStrLn sc
    putStrLn ""
    pure ok
  printf "%d of %d scenarios behaved as expected\n" (length (filter id oks)) (length oks)
  unless (and oks) exitFailure
