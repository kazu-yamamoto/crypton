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
    pickSlowCall,
) where

-- | How long a message may be and still be handed to an unsafe foreign call:
-- the largest TLS 1.3 record, 2^14 + 256 bytes of ciphertext (RFC 8446 5.2),
-- so every TLS record and every datagram takes the unsafe call.  That is
-- about two microseconds of work.
shortMessage :: Int
shortMessage = 16384 + 256

-- | The unsafe import for a message of at most 'shortMessage' bytes, the
-- safe one otherwise.
pickCall :: Int -> a -> a -> a
pickCall len short long
    | len <= shortMessage = short
    | otherwise = long
{-# INLINE pickCall #-}

-- | 'pickCall' for a primitive about so many times slower than the ciphers
-- 'shortMessage' was chosen for.
pickSlowCall :: Int -> Int -> a -> a -> a
pickSlowCall times len short long
    | len <= shortMessage `quot` times = short
    | otherwise = long
{-# INLINE pickSlowCall #-}
