{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- |
-- Module      : Crypto.Hash.CSHAKE
-- License     : BSD-style
-- Maintainer  : Kazu Yamamoto <kazu@iij.ad.jp>
-- Stability   : experimental
-- Portability : unknown
--
-- cSHAKE, the customizable SHAKE extendable output function defined in NIST
-- SP800-185.
--
-- The output length is the SHAKE type's bit length, so
-- @t'CSHAKE' (t'Crypto.Hash.Algorithms.SHAKE128' 256)@ is cSHAKE128 with 256
-- bits of output.
module Crypto.Hash.CSHAKE (
    HashSHAKE,
    CSHAKE (..),
    cshake,

    -- * Incremental
    Context,
    initialize,
    update,
    updates,
    finalize,
) where

import qualified Crypto.Hash as H
import Crypto.Hash.SHAKE (HashSHAKE (..))
import Crypto.Hash.Types (Digest (..), HashAlgorithm (..))
import Crypto.Internal.Builder
import Crypto.Internal.ByteArray (allocAndFreezePrim)
import Crypto.Internal.Imports
import Crypto.Internal.SP800185
import Data.ByteArray (ByteArrayAccess)
import qualified Data.ByteArray as B
import Foreign.Ptr (Ptr)

-- | cSHAKE output over the SHAKE variant @a@.
newtype CSHAKE a = CSHAKE {cshakeGetDigest :: Digest a}
    deriving (Eq, Ord, ByteArrayAccess, NFData)

instance Show (CSHAKE a) where
    show = show . cshakeGetDigest

-- | Computes cSHAKE of a message with a function name and customization
-- string.
cshake
    :: ( HashSHAKE a
       , ByteArrayAccess name
       , ByteArrayAccess custom
       , ByteArrayAccess ba
       )
    => name -> custom -> ba -> CSHAKE a
cshake name custom msg = finalize $ update (initialize name custom) msg

-- | Ongoing cSHAKE state.
data Context a
    = ContextSHAKE !(H.Context a)
    | ContextCSHAKE !(H.Context a)

-- | Starts a cSHAKE computation with a function name and customization string.
initialize
    :: forall a name custom
     . (HashSHAKE a, ByteArrayAccess name, ByteArrayAccess custom)
    => name -> custom -> Context a
initialize name custom
    | B.null name && B.null custom = ContextSHAKE H.hashInit
    | otherwise = ContextCSHAKE $ H.hashUpdate H.hashInit prefix
  where
    w = hashBlockSize (undefined :: a)
    prefix =
        buildAndFreeze (bytepad (encodeString name <> encodeString custom) w)
            :: B.Bytes

-- | Adds input to a cSHAKE computation.
update :: (HashSHAKE a, ByteArrayAccess ba) => Context a -> ba -> Context a
update (ContextSHAKE ctx) = ContextSHAKE . H.hashUpdate ctx
update (ContextCSHAKE ctx) = ContextCSHAKE . H.hashUpdate ctx

-- | Adds several inputs to a cSHAKE computation.
updates :: (HashSHAKE a, ByteArrayAccess ba) => Context a -> [ba] -> Context a
updates (ContextSHAKE ctx) = ContextSHAKE . H.hashUpdates ctx
updates (ContextCSHAKE ctx) = ContextCSHAKE . H.hashUpdates ctx

-- | Finishes a cSHAKE computation.
finalize :: forall a. HashSHAKE a => Context a -> CSHAKE a
finalize (ContextSHAKE ctx) = CSHAKE $ H.hashFinalize ctx
finalize (ContextCSHAKE ctx) = CSHAKE $ Digest $
    allocAndFreezePrim (hashDigestSize (undefined :: a)) $
        \(dig :: Ptr (Digest a)) -> do
            ((!_) :: B.Bytes) <- B.copy ctx $ \(p :: Ptr (H.Context a)) ->
                cshakeInternalFinalize p dig
            return ()
