{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- |
-- Module      : Crypto.Hash.TupleHash
-- License     : BSD-style
-- Maintainer  : Kazu Yamamoto <kazu@iij.ad.jp>
-- Stability   : experimental
-- Portability : unknown
--
-- TupleHash, the hash of a sequence of byte strings defined in NIST
-- SP800-185.
--
-- The output length is the SHAKE type's bit length, so
-- @t'TupleHash' (t'Crypto.Hash.Algorithms.SHAKE128' 256)@ is TupleHash128
-- with 256 bits of output.
module Crypto.Hash.TupleHash (
    HashSHAKE,
    TupleHash (..),
    tupleHash,

    -- * Incremental
    Context,
    initialize,
    update,
    updates,
    finalize,
) where

import qualified Crypto.Hash.CSHAKE as CSHAKE
import Crypto.Hash.SHAKE (HashSHAKE (..))
import Crypto.Hash.Types (Digest)
import Crypto.Internal.Builder
import Crypto.Internal.Imports
import Crypto.Internal.SP800185
import Data.ByteArray (ByteArrayAccess)
import qualified Data.ByteArray as B
import qualified Data.List as L

-- | TupleHash output over the SHAKE variant @a@.
newtype TupleHash a = TupleHash {tupleHashGetDigest :: Digest a}
    deriving (Eq, Ord, ByteArrayAccess, NFData)

instance Show (TupleHash a) where
    show = show . tupleHashGetDigest

-- | Computes TupleHash of a list of elements with a customization string.
tupleHash
    :: (HashSHAKE a, ByteArrayAccess custom, ByteArrayAccess ba)
    => custom -> [ba] -> TupleHash a
tupleHash custom = finalize . updates (initialize custom)

-- | Ongoing TupleHash state.
newtype Context a = Context (CSHAKE.Context a)

-- | Starts a TupleHash computation with a customization string.
initialize :: (HashSHAKE a, ByteArrayAccess custom) => custom -> Context a
initialize = Context . CSHAKE.initialize functionName

-- | Adds one element to a TupleHash computation.
--
-- Adding @\"ab\"@ and then @\"c\"@ differs from adding @\"abc\"@.
update :: (HashSHAKE a, ByteArrayAccess ba) => Context a -> ba -> Context a
update (Context ctx) x = Context $ CSHAKE.update (CSHAKE.update ctx prefix) x
  where
    prefix = buildAndFreeze (leftEncode (8 * B.length x)) :: B.Bytes

-- | Adds each list item as a separate element.
updates :: (HashSHAKE a, ByteArrayAccess ba) => Context a -> [ba] -> Context a
updates = L.foldl' update

-- | Finishes a TupleHash computation.
finalize :: forall a. HashSHAKE a => Context a -> TupleHash a
finalize (Context ctx) =
    TupleHash $
        CSHAKE.cshakeGetDigest $
            CSHAKE.finalize $
                CSHAKE.update ctx suffix
  where
    l = cshakeOutputLength (undefined :: a)
    suffix = buildAndFreeze (rightEncode l) :: B.Bytes

-- "TupleHash"
functionName :: B.Bytes
functionName = B.pack [84, 117, 112, 108, 101, 72, 97, 115, 104]
