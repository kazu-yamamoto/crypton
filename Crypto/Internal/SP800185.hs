-- |
-- Module      : Crypto.Internal.SP800185
-- License     : BSD-style
-- Maintainer  : Kazu Yamamoto <kazu@iij.ad.jp>
-- Stability   : experimental
-- Portability : unknown
--
-- Input encodings from NIST SP800-185.
module Crypto.Internal.SP800185 (
    bytepad,
    encodeString,
    encodeLength,
    leftEncode,
    rightEncode,
) where

import Crypto.Internal.Builder
import Data.Bits (shiftR)
import Data.ByteArray (ByteArrayAccess)
import qualified Data.ByteArray as B

-- | Prefixes @x@ with @left_encode(w)@ and zero-pads it to a multiple of @w@.
bytepad :: Builder -> Int -> Builder
bytepad x w = prefix <> x <> zero padLen
  where
    prefix = leftEncode (toInteger w)
    padLen = (w - builderLength prefix - builderLength x) `mod` w

-- | Encodes a byte string prefixed with its bit length.
encodeString :: ByteArrayAccess bin => bin -> Builder
encodeString s = encodeLength s <> bytes s

-- | @left_encode@ of the bit length of a byte string.  The length is taken
-- as an 'Integer' first: eight times it overflows a 32-bit 'Int' at 256 MiB.
encodeLength :: ByteArrayAccess bin => bin -> Builder
encodeLength s = leftEncode (8 * toInteger (B.length s))

-- | Encodes an integer with its byte length first.
leftEncode :: Integer -> Builder
leftEncode x = byte len <> digits
  where
    digits = i2osp x
    len = fromIntegral (builderLength digits)

-- | Encodes an integer with its byte length last.
rightEncode :: Integer -> Builder
rightEncode x = digits <> byte len
  where
    digits = i2osp x
    len = fromIntegral (builderLength digits)

i2osp :: Integer -> Builder
i2osp i
    | i >= 256 = i2osp (shiftR i 8) <> byte (fromIntegral i)
    | otherwise = byte (fromIntegral i)
