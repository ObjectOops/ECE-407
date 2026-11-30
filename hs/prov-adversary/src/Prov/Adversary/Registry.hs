-- | The list of all scenarios, shared by the @prov attack@ subcommand, the web demo and the test suite.
--
-- Image-level scenarios (Victor's view: tampered pixels, moved sidecars,
-- copied watermarks) live in Python, @py/provimg/attacks.py@.
module Prov.Adversary.Registry
  ( scenarios
  , findScenario
  , runScenario
  ) where

import Data.List (find)

import Prov.Adversary.Alice (aliceScenarios)
import Prov.Adversary.Bob (bobScenarios)
import Prov.Adversary.Forgery (forgeryScenarios)
import Prov.Adversary.Linking (linkingScenario)
import Prov.Adversary.Scenario

scenarios :: [Scenario]
scenarios = bobScenarios ++ forgeryScenarios ++ aliceScenarios ++ [linkingScenario]

findScenario :: String -> Maybe Scenario
findScenario name = find ((== name) . scId) scenarios

-- | Run a scenario, logging its description, the attack's steps and the
-- result. Returns the result and whether it matches the expectation.
runScenario :: Env -> Log -> Scenario -> IO (Result, Bool)
runScenario env say sc = do
  say ("== " <> scId sc <> ": " <> scTitle sc <> " [" <> show (scParty sc) <> ", " <> show (scGoal sc) <> ", expected: " <> expected (scExpected sc) <> "]")
  say (scDescription sc)
  r <- scRun sc env (say . ("  " <>))
  let ok = matches (scExpected sc) r
  say ((if ok then "  as expected, " else "  UNEXPECTED, ") <> resultSummary r)
  pure (r, ok)
  where
    expected ExpectDefended = "defended"
    expected (KnownLimitation item) = "known limitation " <> item
