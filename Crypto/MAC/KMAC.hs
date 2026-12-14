{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- |
-- Module      : Crypto.MAC.KMAC
-- License     : BSD-style
-- Maintainer  : Olivier Chéron <olivier.cheron@gmail.com>
-- Stability   : experimental
-- Portability : unknown
--
-- Provide the KMAC (Keccak Message Authentication Code) algorithm, derived from
-- the SHA-3 base algorithm Keccak and defined in NIST SP800-185.
module Crypto.MAC.KMAC (
    HashSHAKE,
    kmac,
    KMAC (..),

    -- * Incremental
    Context,
    initialize,
    update,
    updates,
    finalize,
) where

import qualified Crypto.Hash.CSHAKE as CSHAKE
import Crypto.Hash.SHAKE (HashSHAKE (..))
import Crypto.Hash.Types (Digest (..), HashAlgorithm (..))
import Crypto.Internal.Builder
import Crypto.Internal.Imports
import Crypto.Internal.SP800185
import Data.ByteArray (ByteArrayAccess)
import qualified Data.ByteArray as B

-- | Represent a KMAC that is a phantom type with the hash used to produce the
-- mac.
--
-- The Eq instance is constant time.  No Show instance is provided, to avoid
-- printing by mistake.
newtype KMAC a = KMAC {kmacGetDigest :: Digest a}
    deriving (ByteArrayAccess, NFData)

instance Eq (KMAC a) where
    (KMAC b1) == (KMAC b2) = B.constEq b1 b2

-- | Compute a KMAC using the supplied customization string and key.
kmac
    :: (HashSHAKE a, ByteArrayAccess string, ByteArrayAccess key, ByteArrayAccess ba)
    => string -> key -> ba -> KMAC a
kmac str key msg = finalize $ updates (initialize str key) [msg]

-- | Represent an ongoing KMAC state, that can be appended with 'update' and
-- finalized to a t'KMAC' with 'finalize'.
newtype Context a = Context (CSHAKE.Context a)

-- | Initialize a new incremental KMAC context with the supplied customization
-- string and key.
initialize
    :: forall a string key
     . (HashSHAKE a, ByteArrayAccess string, ByteArrayAccess key)
    => string -> key -> Context a
initialize str key = Context $ CSHAKE.update (CSHAKE.initialize n str) p
  where
    n = B.pack [75, 77, 65, 67] :: B.Bytes -- "KMAC"
    w = hashBlockSize (undefined :: a)
    p = buildAndFreeze (bytepad (encodeString key) w) :: B.ScrubbedBytes

-- | Incrementally update a KMAC context.
update :: (HashSHAKE a, ByteArrayAccess ba) => Context a -> ba -> Context a
update (Context ctx) = Context . CSHAKE.update ctx

-- | Incrementally update a KMAC context with multiple inputs.
updates :: (HashSHAKE a, ByteArrayAccess ba) => Context a -> [ba] -> Context a
updates (Context ctx) = Context . CSHAKE.updates ctx

-- | Finalize a KMAC context and return the KMAC.
finalize :: forall a. HashSHAKE a => Context a -> KMAC a
finalize (Context ctx) =
    KMAC $ CSHAKE.cshakeGetDigest $ CSHAKE.finalize $ CSHAKE.update ctx suffix
  where
    l = cshakeOutputLength (undefined :: a)
    suffix = buildAndFreeze (rightEncode (toInteger l)) :: B.Bytes
