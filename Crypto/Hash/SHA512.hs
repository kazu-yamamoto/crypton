{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveDataTypeable #-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE TypeFamilies #-}

-- |
-- Module      : Crypto.Hash.SHA512
-- License     : BSD-style
-- Maintainer  : Vincent Hanquez <vincent@snarc.org>
-- Stability   : experimental
-- Portability : unknown
--
-- Module containing the binding functions to work with the
-- SHA512 cryptographic hash.
module Crypto.Hash.SHA512 (SHA512 (..)) where

import Crypto.Hash.Types
import Data.Data
import Data.Word (Word32, Word8)
import Foreign.Ptr (Ptr)

-- | SHA512 cryptographic hash algorithm
data SHA512 = SHA512
    deriving (Show, Data)

instance HashAlgorithm SHA512 where
    type HashBlockSize SHA512 = 128
    type HashDigestSize SHA512 = 64
    type HashInternalContextSize SHA512 = 256
    hashBlockSize _ = 128
    hashDigestSize _ = 64
    hashInternalContextSize _ = 256
    hashInternalInit = c_sha512_init
    hashInternalUpdate = c_sha512_update
    hashInternalFinalize = c_sha512_finalize
    hashInternalRfc6979 _ = 4

instance HashAlgorithmPrefix SHA512 where
    hashInternalFinalizePrefix = c_sha512_finalize_prefix

foreign import ccall unsafe "crypton_sha512_init"
    c_sha512_init :: Ptr (Context a) -> IO ()

c_sha512_update :: Ptr (Context a) -> Ptr Word8 -> Word32 -> IO ()
c_sha512_update = updateBySize c_sha512_update_unsafe c_sha512_update_safe

foreign import ccall unsafe "crypton_sha512_update"
    c_sha512_update_unsafe :: Ptr (Context a) -> Ptr Word8 -> Word32 -> IO ()

foreign import ccall "crypton_sha512_update"
    c_sha512_update_safe :: Ptr (Context a) -> Ptr Word8 -> Word32 -> IO ()

foreign import ccall unsafe "crypton_sha512_finalize"
    c_sha512_finalize :: Ptr (Context a) -> Ptr (Digest a) -> IO ()

foreign import ccall "crypton_sha512_finalize_prefix"
    c_sha512_finalize_prefix
        :: Ptr (Context a) -> Ptr Word8 -> Word32 -> Word32 -> Ptr (Digest a) -> IO ()
