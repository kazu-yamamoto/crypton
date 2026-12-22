-- |
-- Module      : Crypto.Cipher.AES.GCM
-- License     : BSD-style
-- Maintainer  : Kazu Yamamoto <kazu@iij.ad.jp>
-- Stability   : experimental
-- Portability : unknown
--
-- AES-GCM for callers that send many short messages under one key, which is
-- what a datagram transport does.
--
-- The interface in "Crypto.Cipher.Types" builds a state from the key /and/
-- the nonce and then walks it through appending the additional data,
-- encrypting and finalizing, copying the state at each step.  For a stream
-- that is nothing next to the encryption.  For a QUIC packet it is most of
-- the work: the key schedule and the table of multiples of @H@ depend on the
-- key alone, and rebuilding them for every nonce costs more than encrypting
-- 1440 bytes.
--
-- So here a t'Context' is built from the key once and holds both, and
-- 'encrypt' takes a nonce and a whole message and answers in one call.
--
-- > ctx <- throwCryptoError <$> pure (newContext key)
-- > let packet = encrypt ctx nonce header plaintext 16
--
-- This runs on AES-NI and carry-less multiply, or on the ARMv8 cryptographic
-- extension, and makes no branch and no memory access that depends on the key
-- or on the data.  Where the processor has neither, AES falls back to a
-- bitsliced implementation that is constant time as well, only slower; see the
-- side channels section of the README, and
-- 'Crypto.System.CPU.processorOptions' for which is in use.
--
-- The result is the ciphertext with the tag after it, which is the shape a
-- packet wants.  'decrypt' takes that shape back, compares the tag itself and
-- answers 'Nothing' when it does not match.
--
-- This computes the same thing as the general interface; the tests hold it to
-- that on the same vectors.
module Crypto.Cipher.AES.GCM (
    Context,
    newContext,
    encrypt,
    decrypt,
    decryptWithTag,

    -- * Header protection
    HeaderKey,
    newHeaderKey,
    encryptWithMask,
) where

import Crypto.Cipher.AES.Primitive (
    AES,
    AESGCMKey,
    gcmFullDecrypt,
    gcmFullDecryptTag,
    gcmFullEncrypt,
    gcmFullEncryptMask,
    gcmKeyInit,
    initAES,
 )
import Crypto.Cipher.Types (AuthTag)
import Crypto.Cipher.Types.AEAD (minimumTagLength)
import Crypto.Error
import Crypto.Internal.ByteArray (ByteArray, ByteArrayAccess)
import qualified Crypto.Internal.ByteArray as B
import Data.Word (Word8)
import Foreign.Ptr (Ptr)

-- | Everything a key determines: the AES key schedule and the table of
-- multiples of @H@.  Build it once and encrypt as many messages under it as
-- the key is good for.
data Context = Context !AES !AESGCMKey

-- | Take a key of 16, 24 or 32 bytes.  Any other length is reported as
-- 'CryptoError_KeySizeInvalid'.
newContext :: ByteArrayAccess key => key -> CryptoFailable Context
newContext k = do
    aes <- initAES k
    return $ Context aes (gcmKeyInit aes)

-- | Encrypt one message: the nonce, the additional data that is
-- authenticated but not encrypted, the plaintext, and how many bytes of tag
-- to produce, which GCM allows between 4 and 16.  Any other length throws
-- 'CryptoError_AuthenticationTagSizeInvalid', and so does 'decryptWithTag'.
--
-- The answer is the ciphertext followed by the tag.
--
-- A nonce must not be used twice with the same t'Context'.  Twelve bytes is
-- the size GCM is defined for and the only one that does not cost a further
-- pass.  A nonce of no bytes is refused: it would hand out the key GCM
-- authenticates with, so 'encrypt' and 'decryptWithTag' throw
-- 'CryptoError_IvSizeInvalid' for it, 'decrypt' gives 'Nothing' and
-- 'encryptWithMask' gives 'False'.
{-# INLINABLE encrypt #-}
encrypt
    :: ( ByteArrayAccess nonce
       , ByteArrayAccess aad
       , ByteArrayAccess ba
       , ByteArray output
       )
    => Context
    -> nonce
    -> aad
    -> ba
    -> Int
    -> output
encrypt (Context aes gk) nonce aad input taglen
    | tooLongForC aad input =
        throwCryptoError (CryptoFailed CryptoError_ParameterInvalid)
    | badNonce nonce =
        throwCryptoError (CryptoFailed CryptoError_IvSizeInvalid)
    | badTagLength taglen =
        throwCryptoError (CryptoFailed CryptoError_AuthenticationTagSizeInvalid)
    | otherwise = gcmFullEncrypt aes gk nonce aad input taglen

-- | Decrypt one message, in the shape 'encrypt' produced: the ciphertext with
-- its tag after it.  The tag is compared here, every byte of it whatever the
-- answer, and a message whose tag does not match gives 'Nothing' rather than
-- the plaintext.
--
-- 'Nothing' also comes back when the nonce has no bytes, the input is
-- shorter than the tag, or the tag length is outside 4 to 16.
{-# INLINABLE decrypt #-}
decrypt
    :: (ByteArrayAccess nonce, ByteArrayAccess aad, ByteArray ba)
    => Context
    -> nonce
    -> aad
    -> ba
    -> Int
    -> Maybe ba
decrypt (Context aes gk) nonce aad input taglen
    | tooLongForC aad input = Nothing
    | badNonce nonce || badTagLength taglen || B.length input < taglen = Nothing
    | otherwise = gcmFullDecrypt aes gk nonce aad body tag
  where
    (body, tag) = B.splitAt (B.length input - taglen) input

-- | Decrypt one message, the tag kept apart, and hand back the tag this end
-- computed.
--
-- For a caller whose protocol hands it the tag separately from the
-- ciphertext, so that 'decrypt' -- which wants the two together and compares
-- them itself -- does not fit.  Compare the two tags with '=='; the 'Eq'
-- instance of t'AuthTag' is a constant-time comparison, and taking them apart
-- to compare the bytes is how this goes wrong.
--
-- Nothing here says whether the message is authentic.  Until the comparison
-- is made and has come out equal, what this returns is not plaintext, it is
-- what the ciphertext turns into, and a caller must not act on it.
{-# INLINABLE decryptWithTag #-}
decryptWithTag
    :: (ByteArrayAccess nonce, ByteArrayAccess aad, ByteArray ba)
    => Context
    -> nonce
    -> aad
    -> ba
    -> Int
    -> (ba, AuthTag)
decryptWithTag (Context aes gk) nonce aad input taglen
    | tooLongForC aad input =
        throwCryptoError (CryptoFailed CryptoError_ParameterInvalid)
    | badNonce nonce =
        throwCryptoError (CryptoFailed CryptoError_IvSizeInvalid)
    | badTagLength taglen =
        throwCryptoError (CryptoFailed CryptoError_AuthenticationTagSizeInvalid)
    | otherwise = gcmFullDecryptTag aes gk nonce aad input taglen

----------------------------------------------------------------

-- | The key schedule for header protection, which QUIC keeps separately from
-- the one it encrypts with.  Built once, like a t'Context'.
newtype HeaderKey = HeaderKey AES

-- | Take a header protection key of 16, 24 or 32 bytes.
newHeaderKey :: ByteArrayAccess key => key -> CryptoFailable HeaderKey
newHeaderKey k = HeaderKey <$> initAES k

-- | Encrypt one message and, from a sample of the ciphertext it just
-- produced, make the header protection mask -- in one call, into two buffers
-- the caller already has.
--
-- QUIC takes its sample from the ciphertext, so the mask cannot be had before
-- the encryption.  It can be had before coming back, and with the buffers
-- already there nothing is allocated for either.  On an Apple M4 the mask
-- then costs about 0.02 us, where asking for it separately costs 0.11.
--
-- The sealed message wants @length input + taglen@ bytes and the mask
-- sixteen.  @sampleOffset@ says where the sixteen bytes of sample begin in
-- the sealed message, counting the tag as part of it.
--
-- 'False' comes back, and nothing is written, when the nonce has no bytes,
-- the sample would not fit, or the tag length is outside 4 to 16.
{-# INLINABLE encryptWithMask #-}
encryptWithMask
    :: (ByteArrayAccess nonce, ByteArrayAccess aad, ByteArrayAccess ba)
    => Context
    -> HeaderKey
    -> nonce
    -> aad
    -> ba
    -> Int
    -- ^ tag length
    -> Int
    -- ^ sample offset
    -> Ptr Word8
    -- ^ where the sealed message goes
    -> Ptr Word8
    -- ^ where the sixteen bytes of mask go
    -> IO Bool
encryptWithMask (Context aes gk) (HeaderKey hp) nonce aad input taglen off outp maskp
    | tooLongForC aad input = return False
    | badNonce nonce = return False
    -- subtract rather than add, so that an offset near maxBound cannot wrap
    | off < 0 || badTagLength taglen || off > B.length input + taglen - 16 =
        return False
    | otherwise = do
        gcmFullEncryptMask aes gk hp nonce aad input taglen off outp maskp
        return True

-- | The C behind all four takes its lengths as @uint32_t@, so a message or
-- its additional data from 2^32 bytes up cannot be handed to it: the length
-- would be truncated and most of the buffer left untouched, with nothing to
-- say so.  There is no splitting the work here -- the C does the whole
-- message in one call, tag and all -- so such a message is refused.
tooLongForC
    :: (ByteArrayAccess aad, ByteArrayAccess ba) => aad -> ba -> Bool
tooLongForC aad input =
    B.overCLength (B.length aad) || B.overCLength (B.length input)

-- | SP 800-38D 5.2.1.1 asks for at least one byte of IV, and this is why.
--
-- GCM builds its pre-counter block from a nonce that is not twelve bytes as
-- @J0 = GHASH_H(IV || 0^s || [0]_64 || [len(IV)]_64)@.  For an empty IV that
-- input is one block of zeros, so @J0@ is zero, and the tag of a message
-- becomes @GHASH_H(A, C) XOR E(K, 0^128)@ -- where @E(K, 0^128)@ is the
-- definition of @H@.  The tag of an empty message under an empty nonce is
-- therefore @H@ itself, and any other full tag gives @H@ as the root of a
-- known polynomial.
--
-- @H@ belongs to the key, not to the nonce.  An attacker holding it, plus one
-- genuine message under any nonce, has @E(K, J0)@ for that nonce and can make
-- a tag that verifies for data of their own -- under a correct twelve-byte
-- nonce, and for every nonce they have seen.  One encryption with an empty
-- nonce and a full tag ends the authenticity of everything under the key.
--
-- 'Crypto.Cipher.AES.Primitive.gcmAeadInit' refuses the empty IV for this
-- reason, and these four have to as well.  Only the empty one is refused:
-- SP 800-38D allows every length from one byte up.
--
-- One past what the C can be told the length of is refused as well: it would
-- be cut short, and equal another nonce.
badNonce :: ByteArrayAccess nonce => nonce -> Bool
badNonce nonce = len == 0 || B.overCLength len
  where
    len = B.length nonce

-- | GCM makes a sixteen-byte tag and a shorter one is a prefix of it.  Below
-- 'minimumTagLength' it authenticates next to nothing, and past sixteen the
-- C code would read beyond the tag it computed.
badTagLength :: Int -> Bool
badTagLength t = t < minimumTagLength || t > 16
