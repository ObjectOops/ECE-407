-- | Runs every scenario in the registry and checks its outcome matches the expected one.
-- The scenarios arrive in M8; until then the tree is empty.
module Main (main) where

import Test.Tasty

main :: IO ()
main = defaultMain (testGroup "prov-adversary" [])
