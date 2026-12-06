-- |
-- Module      : Crypto.Internal.ForeignCall
-- License     : BSD-style
-- Stability   : experimental
-- Portability : unknown
--
-- Choosing between the safe and the unsafe import of one C function.
--
-- A safe call gives up its capability and takes it back, which costs a pair
-- of futex calls on Linux whatever the length; for a packet that is a large
-- part of the work.  An unsafe call keeps the capability, and so holds up
-- the garbage collector, for as long as it runs, so it is only for work that
-- is over quickly.
module Crypto.Internal.ForeignCall (
    shortMessage,
    pickCall,
) where

-- | How long a message may be and still be handed to an unsafe foreign call.
-- Four kibibytes is about half a microsecond of work, and it takes in a
-- datagram of any size a network will carry.
shortMessage :: Int
shortMessage = 4096

-- | The unsafe import for a message of at most 'shortMessage' bytes, the
-- safe one otherwise.
pickCall :: Int -> a -> a -> a
pickCall len short long
    | len <= shortMessage = short
    | otherwise = long
{-# INLINE pickCall #-}
