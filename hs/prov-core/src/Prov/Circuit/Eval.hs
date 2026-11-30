-- | The plaintext backend: wires are 'Bool's and gates are the boolean
-- operations. This is the reference every other backend is checked against
-- (implementation notes §6: "garbled ≠ plaintext" pinpoints garbling bugs).
module Prov.Circuit.Eval
  ( plainBackend
  , evalCircuit
  , evalBuild
  ) where

import Prov.Circuit.DSL

plainBackend :: Backend Bool
plainBackend =
  Backend
    { bXor = \a b -> pure (a /= b)
    , bAnd = \a b -> pure (a && b)
    , bNot = pure . not
    }

-- | Evaluate a circuit on concrete input bits.
evalCircuit :: Circuit -> [Bool] -> IO [Bool]
evalCircuit c ins
  | length ins /= circInputs c = error ("evalCircuit: expected " <> show (circInputs c) <> " inputs, got " <> show (length ins))
  | otherwise = evalBuild (circBuild c) ins

-- | Evaluate any circuit-building function on concrete bits (for tests of
-- individual combinators).
evalBuild :: ([Bit Bool] -> Build Bool [Bit Bool]) -> [Bool] -> IO [Bool]
evalBuild f ins = map value <$> runBuild plainBackend (f (map Var ins))
  where
    value (Const b) = b
    value (Var b) = b
