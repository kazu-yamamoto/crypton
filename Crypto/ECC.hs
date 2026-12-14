{-# LANGUAGE DeriveDataTypeable #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeFamilies #-}

-- |
-- Module      : Crypto.ECC
-- License     : BSD-style
-- Maintainer  : Vincent Hanquez <vincent@snarc.org>
-- Stability   : experimental
-- Portability : unknown
--
-- Elliptic Curve Cryptography
--
-- == Timing
--
-- t'Curve_P256R1' reaches a dedicated implementation whose scalar
-- multiplication does not branch on the scalar.  t'Curve_P384R1' and
-- t'Curve_P521R1' do not: they are built on "Crypto.ECC.Simple.Prim", whose
-- scalar multiplication is a double-and-add over @Integer@ and is
-- documented there as vulnerable to timing attacks.
--
-- That matters wherever the scalar is secret, which is both operations that
-- have one: 'ecdh', which multiplies by the private key, and ECDSA signing,
-- which multiplies by the secret nonce.  Verification and public-key
-- derivation work on values an attacker already has, so they are unaffected.
--
-- Note also that @Integer@ arithmetic is variable-time underneath, so no
-- curve built on "Crypto.ECC.Simple.Prim" can be made constant-time without
-- leaving it.  Where that matters, use t'Curve_P256R1', t'Curve_X25519',
-- t'Curve_X448' or t'Curve_Edwards25519'.
module Crypto.ECC (
    Curve_P256R1 (..),
    Curve_P384R1 (..),
    Curve_P521R1 (..),
    Curve_X25519 (..),
    Curve_X448 (..),
    Curve_Edwards25519 (..),
    EllipticCurve (..),
    EllipticCurveSec1PointCompression (..),
    EllipticCurveDH (..),
    EllipticCurveArith (..),
    EllipticCurveBasepointArith (..),
    KeyPair (..),
    SharedSecret (..),
) where

import qualified Crypto.ECC.Edwards25519 as Edwards25519
import qualified Crypto.ECC.Simple.Prim as Simple
import qualified Crypto.ECC.Simple.Types as Simple
import Crypto.Error
import Crypto.KEM (SharedSecret (..))
import Crypto.Internal.ByteArray (
    ByteArray,
    ByteArrayAccess,
 )
import qualified Crypto.Internal.ByteArray as B
import Crypto.Number.Basic (numBits)
import Crypto.Number.Serialize (i2ospOf_, os2ip)
import qualified Crypto.Number.Serialize.LE as LE
import qualified Crypto.PubKey.Curve25519 as X25519
import qualified Crypto.PubKey.Curve448 as X448
import qualified Crypto.PubKey.ECC.P256 as P256
import Crypto.Random
import Data.ByteArray (convert)
import Data.Data (Data ())
import Data.Kind (Type)
import Data.Proxy

-- | An elliptic curve key pair composed of the private part (a scalar), and
-- the associated point.
data KeyPair curve = KeyPair
    { keypairGetPublic :: !(Point curve)
    , keypairGetPrivate :: !(Scalar curve)
    }

-- | A curve: its points, its scalars, and their encodings.
class EllipticCurve curve where
    -- | Point on an Elliptic Curve
    type Point curve :: Type

    -- | Scalar in the Elliptic Curve domain
    type Scalar curve :: Type

    -- | Generate a new random scalar on the curve.
    -- The scalar will represent a number between 1 and the order of the curve non included
    curveGenerateScalar
        :: MonadRandom randomly => proxy curve -> randomly (Scalar curve)

    -- | Generate a new random keypair
    curveGenerateKeyPair
        :: MonadRandom randomly => proxy curve -> randomly (KeyPair curve)

    -- | Get the curve size in bits
    curveSizeBits :: proxy curve -> Int

    -- | Encode an elliptic curve point into binary form.
    --
    -- On t'Curve_P256R1', t'Curve_P384R1' and t'Curve_P521R1' this is the
    -- SEC 1 v2.0 section 2.3.3 uncompressed encoding (@0x04 || X || Y@).
    encodePoint :: ByteArray bs => proxy curve -> Point curve -> bs

    -- | Try to decode the binary form of an elliptic curve point
    decodePoint :: ByteArray bs => proxy curve -> bs -> CryptoFailable (Point curve)

    -- | Encode an elliptic curve scalar into big-endian form
    encodeScalar :: ByteArray bs => proxy curve -> Scalar curve -> bs

    -- | Try to decode the big-endian form of an elliptic curve scalar
    decodeScalar
        :: ByteArray bs => proxy curve -> bs -> CryptoFailable (Scalar curve)

    scalarToPoint :: proxy curve -> Scalar curve -> Point curve

-- | A curve supporting the SEC 1 v2.0 compressed point encoding, section
-- 2.3.3, and its decoding, section 2.3.4.
class EllipticCurve curve => EllipticCurveSec1PointCompression curve where
    -- | Encode an elliptic curve point into SEC 1 v2.0 section 2.3.3
    -- compressed binary form (@0x02 || X@ when @y@ is even, @0x03 || X@ when
    -- @y@ is odd).
    --
    -- The point must be a valid non-infinity point; passing the point at
    -- infinity raises an exception.
    encodePointCompressed :: ByteArray bs => proxy curve -> Point curve -> bs

    -- | Try to decode the SEC 1 v2.0 section 2.3.4 compressed binary form
    -- of an elliptic curve point (@0x02 || X@ for an even @y@, @0x03 || X@
    -- for an odd @y@).
    --
    -- Only the compressed form is accepted: the uncompressed one (@0x04@) is
    -- refused with 'CryptoError_PointFormatInvalid', as 'decodePoint' refuses
    -- the compressed one.
    decodePointCompressed
        :: ByteArray bs => proxy curve -> bs -> CryptoFailable (Point curve)

-- | A curve with Diffie-Hellman.
class EllipticCurve curve => EllipticCurveDH curve where
    -- | Generate a Diffie hellman secret value.
    --
    -- This is generally just the .x coordinate of the resulting point, that
    -- is not hashed.
    --
    -- use `pointSmul` to keep the result in Point format.
    --
    -- /WARNING:/ Curve implementations may return a special value or an
    -- exception when the public point lies in a subgroup of small order.
    -- This function is adequate when the scalar is in expected range and
    -- contributory behaviour is not needed.  Otherwise use 'ecdh'.
    ecdhRaw :: proxy curve -> Scalar curve -> Point curve -> SharedSecret
    ecdhRaw prx s = throwCryptoError . ecdh prx s

    -- | Generate a Diffie hellman secret value and verify that the result
    -- is not the point at infinity.
    --
    -- This additional test avoids risks existing with function 'ecdhRaw'.
    -- Implementations always return a 'CryptoError' instead of a special
    -- value or an exception.
    ecdh
        :: proxy curve -> Scalar curve -> Point curve -> CryptoFailable SharedSecret

-- | A curve whose points can be added, negated and multiplied.
class (EllipticCurve curve, Eq (Point curve)) => EllipticCurveArith curve where
    -- | Add points on a curve
    pointAdd :: proxy curve -> Point curve -> Point curve -> Point curve

    -- | Negate a curve point
    pointNegate :: proxy curve -> Point curve -> Point curve

    -- | Scalar Multiplication on a curve
    pointSmul :: proxy curve -> Scalar curve -> Point curve -> Point curve

--   -- | Scalar Inverse
--   scalarInverse :: Scalar curve -> Scalar curve

-- | A curve with a base point and scalar arithmetic modulo its order.
class
    (EllipticCurveArith curve, Eq (Scalar curve)) =>
    EllipticCurveBasepointArith curve
    where
    -- | Get the curve order size in bits
    curveOrderBits :: proxy curve -> Int

    -- | Multiply a scalar with the curve base point
    pointBaseSmul :: proxy curve -> Scalar curve -> Point curve

    -- | Multiply the point @p@ with @s2@ and add a lifted to curve value @s1@
    pointsSmulVarTime
        :: proxy curve -> Scalar curve -> Scalar curve -> Point curve -> Point curve
    pointsSmulVarTime prx s1 s2 p = pointAdd prx (pointBaseSmul prx s1) (pointSmul prx s2 p)

    -- | Convert an elliptic curve scalar to an integer
    scalarToInteger :: proxy curve -> Scalar curve -> Integer

    -- | Try to create an elliptic curve scalar from an integer
    scalarFromInteger :: proxy curve -> Integer -> CryptoFailable (Scalar curve)

    -- | Add two scalars and reduce modulo the curve order
    scalarAdd :: proxy curve -> Scalar curve -> Scalar curve -> Scalar curve

    -- | Multiply two scalars and reduce modulo the curve order
    scalarMul :: proxy curve -> Scalar curve -> Scalar curve -> Scalar curve

-- | P256 Curve
--
-- also known as P256
data Curve_P256R1 = Curve_P256R1
    deriving (Show, Data)

instance EllipticCurve Curve_P256R1 where
    type Point Curve_P256R1 = P256.Point
    type Scalar Curve_P256R1 = P256.Scalar
    curveSizeBits _ = 256
    curveGenerateScalar _ = P256.scalarGenerate
    curveGenerateKeyPair _ = toKeyPair <$> P256.scalarGenerate
      where
        toKeyPair scalar = KeyPair (P256.toPoint scalar) scalar
    encodePoint _ p = mxy
      where
        mxy :: forall bs. ByteArray bs => bs
        mxy = B.concat [uncompressed, xy]
          where
            uncompressed, xy :: bs
            uncompressed = B.singleton 4
            xy = P256.pointToBinary p
    decodePoint _ mxy = case B.uncons mxy of
        Nothing -> CryptoFailed CryptoError_PointSizeInvalid
        Just (m, xy)
            -- uncompressed
            | m == 4 -> P256.pointFromBinary xy
            | otherwise -> CryptoFailed CryptoError_PointFormatInvalid
    encodeScalar _ = P256.scalarToBinary
    decodeScalar _ = P256.scalarFromBinary
    scalarToPoint _ = P256.toPoint

instance EllipticCurveSec1PointCompression Curve_P256R1 where
    encodePointCompressed _ = P256.pointToCompressedBinary
    decodePointCompressed _ = P256.pointFromCompressedBinary

instance EllipticCurveArith Curve_P256R1 where
    pointAdd _ a b = P256.pointAdd a b
    pointNegate _ p = P256.pointNegate p
    pointSmul _ s p = P256.pointMul s p

instance EllipticCurveDH Curve_P256R1 where
    ecdhRaw _ s p = SharedSecret $ P256.pointDh s p

    -- An all-zero x-coordinate can be valid. Since P-256's group has prime
    -- order n, s * P is the identity only when P is the identity or the
    -- 256-bit scalar s is zero or n.
    ecdh _ s p
        | P256.pointIsAtInfinity p
            || P256.scalarIsZero s
            || P256.scalarCmp s P256.scalarN == EQ =
            CryptoFailed CryptoError_ScalarMultiplicationInvalid
        | otherwise = CryptoPassed $ SharedSecret $ P256.pointDh s p

instance EllipticCurveBasepointArith Curve_P256R1 where
    curveOrderBits _ = 256
    pointBaseSmul _ = P256.toPoint
    pointsSmulVarTime _ = P256.pointsMulVarTime
    scalarToInteger _ = P256.scalarToInteger
    scalarFromInteger _ = P256.scalarFromInteger
    scalarAdd _ = P256.scalarAdd
    scalarMul _ = P256.scalarMul

-- | NIST P-384.
--
-- Scalar multiplication branches on the scalar; see the note on timing
-- at the head of this module.
data Curve_P384R1 = Curve_P384R1
    deriving (Show, Data)

instance EllipticCurve Curve_P384R1 where
    type Point Curve_P384R1 = Simple.Point Simple.SEC_p384r1
    type Scalar Curve_P384R1 = Simple.Scalar Simple.SEC_p384r1
    curveSizeBits _ = 384
    curveGenerateScalar _ = Simple.scalarGenerate
    curveGenerateKeyPair _ = toKeyPair <$> Simple.scalarGenerate
      where
        toKeyPair scalar = KeyPair (Simple.pointBaseMul scalar) scalar
    encodePoint _ point = encodeECPoint point
    decodePoint _ bs = decodeECPoint bs
    encodeScalar _ = ecScalarToBinary
    decodeScalar _ = ecScalarFromBinary
    scalarToPoint _ = Simple.pointBaseMul

instance EllipticCurveSec1PointCompression Curve_P384R1 where
    encodePointCompressed _ = encodeECPointCompressed
    decodePointCompressed _ = decodeECPointCompressed

instance EllipticCurveArith Curve_P384R1 where
    pointAdd _ a b = Simple.pointAdd a b
    pointNegate _ p = Simple.pointNegate p
    pointSmul _ s p = Simple.pointMul s p

instance EllipticCurveDH Curve_P384R1 where
    ecdh _ s p = encodeECShared prx (Simple.pointMul s p)
      where
        prx = Proxy :: Proxy Simple.SEC_p384r1

instance EllipticCurveBasepointArith Curve_P384R1 where
    curveOrderBits _ = 384
    pointBaseSmul _ = Simple.pointBaseMul
    pointsSmulVarTime _ = ecPointsMulVarTime
    scalarToInteger _ = ecScalarToInteger
    scalarFromInteger _ = ecScalarFromInteger
    scalarAdd _ = ecScalarAdd
    scalarMul _ = ecScalarMul

-- | NIST P-521.
--
-- Scalar multiplication branches on the scalar; see the note on timing
-- at the head of this module.
data Curve_P521R1 = Curve_P521R1
    deriving (Show, Data)

instance EllipticCurve Curve_P521R1 where
    type Point Curve_P521R1 = Simple.Point Simple.SEC_p521r1
    type Scalar Curve_P521R1 = Simple.Scalar Simple.SEC_p521r1
    curveSizeBits _ = 521
    curveGenerateScalar _ = Simple.scalarGenerate
    curveGenerateKeyPair _ = toKeyPair <$> Simple.scalarGenerate
      where
        toKeyPair scalar = KeyPair (Simple.pointBaseMul scalar) scalar
    encodePoint _ point = encodeECPoint point
    decodePoint _ bs = decodeECPoint bs
    encodeScalar _ = ecScalarToBinary
    decodeScalar _ = ecScalarFromBinary
    scalarToPoint _ = Simple.pointBaseMul

instance EllipticCurveSec1PointCompression Curve_P521R1 where
    encodePointCompressed _ = encodeECPointCompressed
    decodePointCompressed _ = decodeECPointCompressed

instance EllipticCurveArith Curve_P521R1 where
    pointAdd _ a b = Simple.pointAdd a b
    pointNegate _ p = Simple.pointNegate p
    pointSmul _ s p = Simple.pointMul s p

instance EllipticCurveDH Curve_P521R1 where
    ecdh _ s p = encodeECShared prx (Simple.pointMul s p)
      where
        prx = Proxy :: Proxy Simple.SEC_p521r1

instance EllipticCurveBasepointArith Curve_P521R1 where
    curveOrderBits _ = 521
    pointBaseSmul _ = Simple.pointBaseMul
    pointsSmulVarTime _ = ecPointsMulVarTime
    scalarToInteger _ = ecScalarToInteger
    scalarFromInteger _ = ecScalarFromInteger
    scalarAdd _ = ecScalarAdd
    scalarMul _ = ecScalarMul

-- | X25519 (RFC 7748), for Diffie-Hellman only.  Points and scalars are
-- the 32-byte strings of RFC 7748, little-endian, not big-endian.
data Curve_X25519 = Curve_X25519
    deriving (Show, Data)

instance EllipticCurve Curve_X25519 where
    type Point Curve_X25519 = X25519.PublicKey
    type Scalar Curve_X25519 = X25519.SecretKey
    curveSizeBits _ = 255
    curveGenerateScalar _ = X25519.generateSecretKey
    curveGenerateKeyPair _ = do
        s <- X25519.generateSecretKey
        return $ KeyPair (X25519.toPublic s) s
    encodePoint _ p = B.convert p
    decodePoint _ bs = X25519.publicKey bs
    encodeScalar _ s = convert s
    decodeScalar _ bs = X25519.secretKey bs
    scalarToPoint _ s = X25519.toPublic s

instance EllipticCurveDH Curve_X25519 where
    ecdhRaw _ s p = SharedSecret $ convert secret
      where
        secret = X25519.dh p s
    ecdh prx s p = checkNonZeroDH (ecdhRaw prx s p)

-- | X448 (RFC 7748), for Diffie-Hellman only.  Points and scalars are the
-- 56-byte strings of RFC 7748, little-endian, not big-endian.
data Curve_X448 = Curve_X448
    deriving (Show, Data)

instance EllipticCurve Curve_X448 where
    type Point Curve_X448 = X448.PublicKey
    type Scalar Curve_X448 = X448.SecretKey
    curveSizeBits _ = 448
    curveGenerateScalar _ = X448.generateSecretKey
    curveGenerateKeyPair _ = do
        s <- X448.generateSecretKey
        return $ KeyPair (X448.toPublic s) s
    encodePoint _ p = B.convert p
    decodePoint _ bs = X448.publicKey bs
    encodeScalar _ s = convert s
    decodeScalar _ bs = X448.secretKey bs
    scalarToPoint _ s = X448.toPublic s

instance EllipticCurveDH Curve_X448 where
    ecdhRaw _ s p = SharedSecret $ convert secret
      where
        secret = X448.dh p s
    ecdh prx s p = checkNonZeroDH (ecdhRaw prx s p)

-- | The twisted Edwards curve of Ed25519, for point and scalar arithmetic;
-- see "Crypto.ECC.Edwards25519".
data Curve_Edwards25519 = Curve_Edwards25519
    deriving (Show, Data)

instance EllipticCurve Curve_Edwards25519 where
    type Point Curve_Edwards25519 = Edwards25519.Point
    type Scalar Curve_Edwards25519 = Edwards25519.Scalar
    curveSizeBits _ = 255
    curveGenerateScalar _ = Edwards25519.scalarGenerate
    curveGenerateKeyPair _ = toKeyPair <$> Edwards25519.scalarGenerate
      where
        toKeyPair scalar = KeyPair (Edwards25519.toPoint scalar) scalar
    encodePoint _ point = Edwards25519.pointEncode point
    decodePoint _ bs = Edwards25519.pointDecode bs
    encodeScalar _ = B.reverse . Edwards25519.scalarEncode
    decodeScalar _ bs
        | B.length bs == 32 = Edwards25519.scalarDecodeLong (B.reverse bs)
        | otherwise = CryptoFailed CryptoError_SecretKeySizeInvalid
    scalarToPoint _ = Edwards25519.toPoint

instance EllipticCurveArith Curve_Edwards25519 where
    pointAdd _ a b = Edwards25519.pointAdd a b
    pointNegate _ p = Edwards25519.pointNegate p
    pointSmul _ s p = Edwards25519.pointMul s p

instance EllipticCurveBasepointArith Curve_Edwards25519 where
    curveOrderBits _ = 253
    pointBaseSmul _ = Edwards25519.toPoint
    pointsSmulVarTime _ = Edwards25519.pointsMulVarTime
    scalarToInteger _ s = LE.os2ip (Edwards25519.scalarEncode s :: B.Bytes)
    scalarFromInteger _ i =
        case LE.i2ospOf 32 i of
            Nothing -> CryptoFailed CryptoError_SecretKeySizeInvalid
            Just bs -> Edwards25519.scalarDecodeLong (bs :: B.Bytes)
    scalarAdd _ = Edwards25519.scalarAdd
    scalarMul _ = Edwards25519.scalarMul

checkNonZeroDH :: SharedSecret -> CryptoFailable SharedSecret
checkNonZeroDH s@(SharedSecret b)
    | B.constAllZero b = CryptoFailed CryptoError_ScalarMultiplicationInvalid
    | otherwise = CryptoPassed s

encodeECShared
    :: Simple.Curve curve
    => Proxy curve -> Simple.Point curve -> CryptoFailable SharedSecret
encodeECShared _ Simple.PointO = CryptoFailed CryptoError_ScalarMultiplicationInvalid
encodeECShared prx (Simple.Point x _) = CryptoPassed . SharedSecret $ i2ospOf_ (Simple.curveSizeBytes prx) x

encodeECPoint
    :: forall curve bs. (Simple.Curve curve, ByteArray bs) => Simple.Point curve -> bs
encodeECPoint Simple.PointO = error "encodeECPoint: cannot serialize point at infinity"
encodeECPoint (Simple.Point x y) = B.concat [uncompressed, xb, yb]
  where
    size = Simple.curveSizeBytes (Proxy :: Proxy curve)
    uncompressed, xb, yb :: bs
    uncompressed = B.singleton 4
    xb = i2ospOf_ size x
    yb = i2ospOf_ size y

-- Prime curves only (the only Simple.Curve instances used by Crypto.ECC),
-- where SEC 1 parity is @odd y@.
encodeECPointCompressed
    :: forall curve bs. (Simple.Curve curve, ByteArray bs) => Simple.Point curve -> bs
encodeECPointCompressed Simple.PointO =
    error "encodeECPointCompressed: cannot serialize point at infinity"
encodeECPointCompressed (Simple.Point x y) = B.concat [prefix, xb]
  where
    size = Simple.curveSizeBytes (Proxy :: Proxy curve)
    prefix, xb :: bs
    prefix = B.singleton (if odd y then 3 else 2)
    xb = i2ospOf_ size x

decodeECPoint
    :: forall curve bs
     . (Simple.Curve curve, ByteArray bs)
    => bs -> CryptoFailable (Simple.Point curve)
decodeECPoint mxy = case B.uncons mxy of
    Nothing -> CryptoFailed CryptoError_PointSizeInvalid
    Just (m, xy)
        -- one encoding per point: each coordinate exactly the field's size
        | m == 4 && B.length xy /= 2 * siz -> CryptoFailed CryptoError_PointSizeInvalid
        -- uncompressed
        | m == 4 ->
            let (xb, yb) = B.splitAt siz xy
                x = os2ip xb
                y = os2ip yb
             in Simple.pointFromIntegers (x, y)
        | otherwise -> CryptoFailed CryptoError_PointFormatInvalid
  where
    siz = Simple.curveSizeBytes (Proxy :: Proxy curve)

decodeECPointCompressed
    :: forall curve bs
     . (Simple.Curve curve, ByteArray bs)
    => bs -> CryptoFailable (Simple.Point curve)
decodeECPointCompressed mxy
    | B.null mxy = CryptoFailed CryptoError_PointSizeInvalid
    -- one encoding per point: x is exactly the field's size
    | (m == 2 || m == 3) && B.length mxy /= 1 + siz =
        CryptoFailed CryptoError_PointSizeInvalid
    | m == 2 || m == 3 =
        Simple.pointFromCompressed (os2ip (B.view mxy 1 siz), m == 3)
    | otherwise = CryptoFailed CryptoError_PointFormatInvalid
  where
    m = B.index mxy 0
    siz = Simple.curveSizeBytes (Proxy :: Proxy curve)

ecPointsMulVarTime
    :: forall curve
     . Simple.Curve curve
    => Simple.Scalar curve
    -> Simple.Scalar curve
    -> Simple.Point curve
    -> Simple.Point curve
ecPointsMulVarTime n1 = Simple.pointAddTwoMuls n1 g
  where
    g = Simple.curveEccG $ Simple.curveParameters (Proxy :: Proxy curve)

ecScalarFromBinary
    :: forall curve bs
     . (Simple.Curve curve, ByteArrayAccess bs)
    => bs -> CryptoFailable (Simple.Scalar curve)
ecScalarFromBinary ba
    | B.length ba /= size = CryptoFailed CryptoError_SecretKeySizeInvalid
    | otherwise = CryptoPassed (Simple.Scalar $ os2ip ba)
  where
    size = ecCurveOrderBytes (Proxy :: Proxy curve)

ecScalarToBinary
    :: forall curve bs
     . (Simple.Curve curve, ByteArray bs)
    => Simple.Scalar curve -> bs
ecScalarToBinary (Simple.Scalar s) = i2ospOf_ size s
  where
    size = ecCurveOrderBytes (Proxy :: Proxy curve)

ecScalarFromInteger
    :: forall curve
     . Simple.Curve curve
    => Integer -> CryptoFailable (Simple.Scalar curve)
ecScalarFromInteger s
    | numBits s > nb = CryptoFailed CryptoError_SecretKeySizeInvalid
    | otherwise = CryptoPassed (Simple.Scalar s)
  where
    nb = 8 * ecCurveOrderBytes (Proxy :: Proxy curve)

ecScalarToInteger :: Simple.Scalar curve -> Integer
ecScalarToInteger (Simple.Scalar s) = s

ecCurveOrderBytes :: Simple.Curve c => proxy c -> Int
ecCurveOrderBytes prx = (numBits n + 7) `div` 8
  where
    n = Simple.curveEccN $ Simple.curveParameters prx

ecScalarAdd
    :: forall curve
     . Simple.Curve curve
    => Simple.Scalar curve -> Simple.Scalar curve -> Simple.Scalar curve
ecScalarAdd (Simple.Scalar a) (Simple.Scalar b) = Simple.Scalar ((a + b) `mod` n)
  where
    n = Simple.curveEccN $ Simple.curveParameters (Proxy :: Proxy curve)

ecScalarMul
    :: forall curve
     . Simple.Curve curve
    => Simple.Scalar curve -> Simple.Scalar curve -> Simple.Scalar curve
ecScalarMul (Simple.Scalar a) (Simple.Scalar b) = Simple.Scalar ((a * b) `mod` n)
  where
    n = Simple.curveEccN $ Simple.curveParameters (Proxy :: Proxy curve)
