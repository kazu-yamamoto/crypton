{-# LANGUAGE ExistentialQuantification #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE OverloadedStrings #-}

module ECCSpec (spec) where

import Data.Either

import qualified Crypto.ECC as ECC
import Crypto.Error

import Data.ByteArray (convert)
import Data.ByteArray.Encoding
import qualified Data.ByteString as B

import Imports

data Curve
    = forall curve.
        (ECC.EllipticCurveDH curve, Show curve, Eq (ECC.Point curve)) =>
      Curve curve

instance Show Curve where
    showsPrec d (Curve curve) = showsPrec d curve

instance Arbitrary Curve where
    arbitrary =
        elements
            [ Curve ECC.Curve_P256R1
            , Curve ECC.Curve_P384R1
            , Curve ECC.Curve_P521R1
            , Curve ECC.Curve_X25519
            , Curve ECC.Curve_X448
            ]

data CurveArith
    = forall curve. (ECC.EllipticCurveBasepointArith curve, Show curve) => CurveArith curve

instance Show CurveArith where
    showsPrec d (CurveArith curve) = showsPrec d curve

instance Arbitrary CurveArith where
    arbitrary =
        elements
            [ CurveArith ECC.Curve_P256R1
            , CurveArith ECC.Curve_P384R1
            , CurveArith ECC.Curve_P521R1
            , CurveArith ECC.Curve_Edwards25519
            ]

data CurveCompressed
    = forall curve.
        ( ECC.EllipticCurveSec1PointCompression curve
        , Show curve
        , Eq (ECC.Point curve)
        ) =>
      CurveCompressed curve

instance Show CurveCompressed where
    showsPrec d (CurveCompressed curve) = showsPrec d curve

instance Arbitrary CurveCompressed where
    arbitrary =
        elements
            [ CurveCompressed ECC.Curve_P256R1
            , CurveCompressed ECC.Curve_P384R1
            , CurveCompressed ECC.Curve_P521R1
            ]

data VectorPoint curve = VectorPoint
    { vpCurve :: curve
    , vpHex :: ByteString
    , vpError :: Maybe CryptoError
    }

vectorsPoint :: [VectorPoint Curve]
vectorsPoint =
    [ VectorPoint
        { vpCurve = Curve ECC.Curve_P256R1
        , vpHex = ""
        , vpError = Just CryptoError_PointSizeInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P256R1
        , vpHex = "00"
        , vpError = Just CryptoError_PointFormatInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P256R1
        , vpHex =
            "0408edd7b50085a952172228aca391beebe9ba942a0ae9eb15bcc8d50795d1a5505221c7b9b3bb4310f165fc3ac3114339db8170ceae6697e0f9736698b33551b8"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P256R1
        , vpHex =
            "04216f25b00717d46deef3402628f6abf265bfa12aea515ae8f100ce415e251e72cd5cd8f47f613a0f4e0f4f9410dd9c85c149cffcb320c2d52bf550a397ec92e5"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P256R1
        , vpHex =
            "0421eba6080610926609bb8d52afd3331ed1b07e0ba4c1441a118b62497d3e85f39a50c865027cdd84298cdf094b7818f2a65ae59f46c971a32ab4ea3c2c93c959"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P256R1
        , vpHex =
            "0400d7fc4050dfe73475502d5d1fadc105d7725508f48da2cd4729bf191fd6490a0001a16f417a27530e756efeb4a228f02db878072b9f833e99a2821d85fa78fc"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P256R1
        , vpHex =
            "040000fc4050dfe73475502d5d1fadc105d7725508f48da2cd4729bf191fd6490a0001a16f417a27530e756efeb4a228f02db878072b9f833e99a2821d85fa78fc"
        , vpError = Just CryptoError_PointCoordinatesInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P256R1
        , vpHex =
            "04d7fc4050dfe73475502d5d1fadc105d7725508f48da2cd4729bf191fd6490a01a16f417a27530e756efeb4a228f02db878072b9f833e99a2821d85fa78fc"
        , vpError = Just CryptoError_PublicKeySizeInvalid -- tests leading zeros
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P256R1
        , vpHex =
            "040000d7fc4050dfe73475502d5d1fadc105d7725508f48da2cd4729bf191fd6490a000001a16f417a27530e756efeb4a228f02db878072b9f833e99a2821d85fa78fc"
        , vpError = Just CryptoError_PublicKeySizeInvalid -- tests leading zeros
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P384R1
        , vpHex = ""
        , vpError = Just CryptoError_PointSizeInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P384R1
        , vpHex = "00"
        , vpError = Just CryptoError_PointFormatInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P384R1
        , vpHex =
            "0409281a103fb1773445e16eec86adb095e32928ccc9c806bd210c649712813bdb6cab40163a8cb163b578ea8dda5eb32cfb5208ebf0d31a6c590fa92f5a61f32dbc0d518b166ea5a9adf9dd21c1bd09932ca21c6a5725ca89542ac57b6a9eca6f"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P384R1
        , vpHex =
            "040c7b3fb575c1db7bc61fe7a456cc34a8289f41e167938a56e5ba2787723f3de2c645112705e13ed24f477730173935ca4e0ff468e7e0acf78a9f59dadff8193a0e23789eb3737730c089b27a0f94de7d95b8db4466d017fb21a5710d6ca85775"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P384R1
        , vpHex =
            "0438e7705220b60460194be63d21c8945be2a211957168fa60f26b2ad4e8f5cd96a7779e7edff4deda9ded63243c2127e273d4444edaaba03b79b6caafc5033432af13776f851c0c7e1080c60d7ee3b61740720ab98461813dab5fb8c31bfa9ed9"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P384R1
        , vpHex =
            "04000836bf09614bf5b3c0ffe9b0822a2cc109a90b13d4d3510ce14f766e7d90875ec4bc8d6bee11fc1fdf97473a67884c00b1e2685367bdb846c95181b0f35a35cfbee04451122cc55a1e363acaa6c002e71b0b6ff7d0f5dc830a32f0e5086189"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P384R1
        , vpHex =
            "04000036bf09614bf5b3c0ffe9b0822a2cc109a90b13d4d3510ce14f766e7d90875ec4bc8d6bee11fc1fdf97473a67884c00b1e2685367bdb846c95181b0f35a35cfbee04451122cc55a1e363acaa6c002e71b0b6ff7d0f5dc830a32f0e5086189"
        , vpError = Just CryptoError_PointCoordinatesInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P384R1
        , vpHex =
            "040836bf09614bf5b3c0ffe9b0822a2cc109a90b13d4d3510ce14f766e7d90875ec4bc8d6bee11fc1fdf97473a67884cb1e2685367bdb846c95181b0f35a35cfbee04451122cc55a1e363acaa6c002e71b0b6ff7d0f5dc830a32f0e5086189"
        , vpError = Just CryptoError_PointSizeInvalid -- SEC1 2.3.4: fixed-length coordinates
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P384R1
        , vpHex =
            "0400000836bf09614bf5b3c0ffe9b0822a2cc109a90b13d4d3510ce14f766e7d90875ec4bc8d6bee11fc1fdf97473a67884c0000b1e2685367bdb846c95181b0f35a35cfbee04451122cc55a1e363acaa6c002e71b0b6ff7d0f5dc830a32f0e5086189"
        , vpError = Just CryptoError_PointSizeInvalid -- SEC1 2.3.4: fixed-length coordinates
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P521R1
        , vpHex = ""
        , vpError = Just CryptoError_PointSizeInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P521R1
        , vpHex = "00"
        , vpError = Just CryptoError_PointFormatInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P521R1
        , vpHex =
            "04000ce5c207335134567026063743df82c1b551a009cf616471f0e23fa9767a50cc7f8771ef13a65c49ce7e1cd1ac3ad721dcc3ddd35f98ae5d380a0832f87a9f0ca4012914911d6bea7f3c481d694fb1645be27c7b66b09b28e261f8030b3fb8206f6a95f6ad73db755765b64f592a799234f8f451cb787abe95b1a54991a799ad0d69da"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P521R1
        , vpHex =
            "04003a5e6c1ce3a6a323757005da17b357db991bd1ad835e6201411f458b5c2edb3c66786b727b7e15fbad7dd74a4b0eb542183b5242e5952061cb85e7229353eb0dc300aac2dbd5232d582481ba7a59a993eb04c4466a1b17ba0015b65c616ce8703e70880969d8d58e633acb29c3ca017eb1b88649387b867466090ce1a57c2b4f8376bb"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P521R1
        , vpHex =
            "04003e0659fe9498695a3d8c88b8e25fa8133c30ab10eccbe9094344c99924f89fb69d9b3acf03bf438328f9cba55fa28a05be9a7e18780706b3728abfee2592aeb86d0001ea5ff64f2ca7a6453c79f80550e971843e073f4f8fec75bad2e52a4483ebf1f16f43d0de27e1967ea22f9722527652fa74439fdc03a569fba29e2d6f7c012db6"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P521R1
        , vpHex =
            "040043f91fd92d9ccd6d5584b265a2a775d222f4a41ff98190677d985e0889737cbe631d525835fe04faffcdebeccb783538280f4600ae82347b0470583abd9def306000a2e9bdc34f42b134517fc1e961befea0affd1f9666361a039192082a892dd722931d5865b62b69d7369e74895120e540cb10030cccb6049d809fbcf3f54537b378"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P521R1
        , vpHex =
            "040000f91fd92d9ccd6d5584b265a2a775d222f4a41ff98190677d985e0889737cbe631d525835fe04faffcdebeccb783538280f4600ae82347b0470583abd9def306000a2e9bdc34f42b134517fc1e961befea0affd1f9666361a039192082a892dd722931d5865b62b69d7369e74895120e540cb10030cccb6049d809fbcf3f54537b378"
        , vpError = Just CryptoError_PointCoordinatesInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P521R1
        , vpHex =
            "0443f91fd92d9ccd6d5584b265a2a775d222f4a41ff98190677d985e0889737cbe631d525835fe04faffcdebeccb783538280f4600ae82347b0470583abd9def3060a2e9bdc34f42b134517fc1e961befea0affd1f9666361a039192082a892dd722931d5865b62b69d7369e74895120e540cb10030cccb6049d809fbcf3f54537b378"
        , vpError = Just CryptoError_PointSizeInvalid -- SEC1 2.3.4: fixed-length coordinates
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_P521R1
        , vpHex =
            "04000043f91fd92d9ccd6d5584b265a2a775d222f4a41ff98190677d985e0889737cbe631d525835fe04faffcdebeccb783538280f4600ae82347b0470583abd9def30600000a2e9bdc34f42b134517fc1e961befea0affd1f9666361a039192082a892dd722931d5865b62b69d7369e74895120e540cb10030cccb6049d809fbcf3f54537b378"
        , vpError = Just CryptoError_PointSizeInvalid -- SEC1 2.3.4: fixed-length coordinates
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X25519
        , vpHex = ""
        , vpError = Just CryptoError_PublicKeySizeInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X25519
        , vpHex = "22cd98c65fb50db3be0d6d359456c0cd3516952a6e7229ff672893944f703f10"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X25519
        , vpHex = "23cd98c65fb50db3be0d6d359456c0cd3516952a6e7229ff672893944f703f10"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X25519
        , vpHex = "0023cd98c65fb50db3be0d6d359456c0cd3516952a6e7229ff672893944f703f10"
        , vpError = Just CryptoError_PublicKeySizeInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X448
        , vpHex = ""
        , vpError = Just CryptoError_PublicKeySizeInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X448
        , vpHex =
            "2b162c2fef165ecbb203e40975ae4424f0f8db25ab582cb96b2e5ffe90a31798b35480b594c99dc32b437e61a74f792d8ecf5fc3e8cfeb75"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X448
        , vpHex =
            "2c162c2fef165ecbb203e40975ae4424f0f8db25ab582cb96b2e5ffe90a31798b35480b594c99dc32b437e61a74f792d8ecf5fc3e8cfeb75"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X448
        , vpHex =
            "002c162c2fef165ecbb203e40975ae4424f0f8db25ab582cb96b2e5ffe90a31798b35480b594c99dc32b437e61a74f792d8ecf5fc3e8cfeb75"
        , vpError = Just CryptoError_PublicKeySizeInvalid
        }
    ]

vectorsWeakPoint :: [VectorPoint Curve]
vectorsWeakPoint =
    [ VectorPoint
        { vpCurve = Curve ECC.Curve_X25519
        , vpHex = "0000000000000000000000000000000000000000000000000000000000000000"
        , vpError = Just CryptoError_ScalarMultiplicationInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X25519
        , vpHex = "0100000000000000000000000000000000000000000000000000000000000000"
        , vpError = Just CryptoError_ScalarMultiplicationInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X25519
        , vpHex = "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"
        , vpError = Just CryptoError_ScalarMultiplicationInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X25519
        , vpHex = "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"
        , vpError = Just CryptoError_ScalarMultiplicationInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X25519
        , vpHex = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        , vpError = Just CryptoError_ScalarMultiplicationInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X25519
        , vpHex = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        , vpError = Just CryptoError_ScalarMultiplicationInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X25519
        , vpHex = "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        , vpError = Just CryptoError_ScalarMultiplicationInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X448
        , vpHex =
            "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        , vpError = Just CryptoError_ScalarMultiplicationInvalid
        }
    , VectorPoint
        { vpCurve = Curve ECC.Curve_X448
        , vpHex =
            "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        , vpError = Just CryptoError_ScalarMultiplicationInvalid
        }
    ]

-- The SEC 1 v2.0 section 2.3.4 compressed form, and what refuses it: valid
-- points, then a truncated or padded x, x outside the field, a non-residue,
-- and the hybrid form.
vectorsPointCompressed :: [VectorPoint CurveCompressed]
vectorsPointCompressed =
    [ VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P256R1
        , vpHex =
            "0208edd7b50085a952172228aca391beebe9ba942a0ae9eb15bcc8d50795d1a550"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P256R1
        , vpHex =
            "03216f25b00717d46deef3402628f6abf265bfa12aea515ae8f100ce415e251e72"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P256R1
        , vpHex =
            "0200d7fc4050dfe73475502d5d1fadc105d7725508f48da2cd4729bf191fd6490a"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P256R1
        , vpHex =
            "020000000000000000000000000000000000000000000000000000000000000000"
        , vpError = Nothing -- x = 0, even y
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P256R1
        , vpHex =
            "030000000000000000000000000000000000000000000000000000000000000000"
        , vpError = Nothing -- x = 0, odd y
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P256R1
        , vpHex =
            "02d7fc4050dfe73475502d5d1fadc105d7725508f48da2cd4729bf191fd6490a"
        , vpError = Just CryptoError_PointSizeInvalid -- SEC1 2.3.4: truncated x
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P256R1
        , vpHex =
            "020000d7fc4050dfe73475502d5d1fadc105d7725508f48da2cd4729bf191fd6490a"
        , vpError = Just CryptoError_PointSizeInvalid -- SEC1 2.3.4: over-padded x
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P256R1
        , vpHex =
            "02ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"
        , vpError = Just CryptoError_PointCoordinatesInvalid -- x == p (out of field)
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P256R1
        , vpHex =
            "03ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        , vpError = Just CryptoError_PointCoordinatesInvalid -- x > p
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P256R1
        , vpHex =
            "020000000000000000000000000000000000000000000000000000000000000001"
        , vpError = Just CryptoError_PointCoordinatesInvalid -- x = 1 non-residue
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P256R1
        , vpHex =
            "0608edd7b50085a952172228aca391beebe9ba942a0ae9eb15bcc8d50795d1a5505221c7b9b3bb4310f165fc3ac3114339db8170ceae6697e0f9736698b33551b8"
        , vpError = Just CryptoError_PointFormatInvalid -- hybrid unsupported
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P384R1
        , vpHex =
            "0309281a103fb1773445e16eec86adb095e32928ccc9c806bd210c649712813bdb6cab40163a8cb163b578ea8dda5eb32c"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P384R1
        , vpHex =
            "0209281a103fb1773445e16eec86adb095e32928ccc9c806bd210c649712813bdb6cab40163a8cb163b578ea8dda5eb32c"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P384R1
        , vpHex =
            "03000836bf09614bf5b3c0ffe9b0822a2cc109a90b13d4d3510ce14f766e7d90875ec4bc8d6bee11fc1fdf97473a67884c"
        , vpError = Nothing -- leading zero byte
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P384R1
        , vpHex =
            "02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        , vpError = Nothing -- x = 0, even y
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P384R1
        , vpHex =
            "03000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        , vpError = Nothing -- x = 0, odd y
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P384R1
        , vpHex =
            "030836bf09614bf5b3c0ffe9b0822a2cc109a90b13d4d3510ce14f766e7d90875ec4bc8d6bee11fc1fdf97473a67884c"
        , vpError = Just CryptoError_PointSizeInvalid -- SEC1 2.3.4: truncated x
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P384R1
        , vpHex =
            "0300000836bf09614bf5b3c0ffe9b0822a2cc109a90b13d4d3510ce14f766e7d90875ec4bc8d6bee11fc1fdf97473a67884c"
        , vpError = Just CryptoError_PointSizeInvalid -- SEC1 2.3.4: over-padded x
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P384R1
        , vpHex =
            "02fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"
        , vpError = Just CryptoError_PointCoordinatesInvalid -- x == p (out of field)
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P384R1
        , vpHex =
            "03ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        , vpError = Just CryptoError_PointCoordinatesInvalid -- x > p
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P384R1
        , vpHex =
            "02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001"
        , vpError = Just CryptoError_PointCoordinatesInvalid -- x = 1 non-residue
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P384R1
        , vpHex =
            "0709281a103fb1773445e16eec86adb095e32928ccc9c806bd210c649712813bdb6cab40163a8cb163b578ea8dda5eb32cfb5208ebf0d31a6c590fa92f5a61f32dbc0d518b166ea5a9adf9dd21c1bd09932ca21c6a5725ca89542ac57b6a9eca6f"
        , vpError = Just CryptoError_PointFormatInvalid -- hybrid unsupported
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P521R1
        , vpHex =
            "02000ce5c207335134567026063743df82c1b551a009cf616471f0e23fa9767a50cc7f8771ef13a65c49ce7e1cd1ac3ad721dcc3ddd35f98ae5d380a0832f87a9f0ca4"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P521R1
        , vpHex =
            "03003a5e6c1ce3a6a323757005da17b357db991bd1ad835e6201411f458b5c2edb3c66786b727b7e15fbad7dd74a4b0eb542183b5242e5952061cb85e7229353eb0dc3"
        , vpError = Nothing
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P521R1
        , vpHex =
            "02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        , vpError = Nothing -- x = 0, even y
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P521R1
        , vpHex =
            "03000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        , vpError = Nothing -- x = 0, odd y
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P521R1
        , vpHex =
            "020ce5c207335134567026063743df82c1b551a009cf616471f0e23fa9767a50cc7f8771ef13a65c49ce7e1cd1ac3ad721dcc3ddd35f98ae5d380a0832f87a9f0ca4"
        , vpError = Just CryptoError_PointSizeInvalid -- SEC1 2.3.4: truncated x
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P521R1
        , vpHex =
            "0200000ce5c207335134567026063743df82c1b551a009cf616471f0e23fa9767a50cc7f8771ef13a65c49ce7e1cd1ac3ad721dcc3ddd35f98ae5d380a0832f87a9f0ca4"
        , vpError = Just CryptoError_PointSizeInvalid -- SEC1 2.3.4: over-padded x
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P521R1
        , vpHex =
            "0201ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        , vpError = Just CryptoError_PointCoordinatesInvalid -- x == p (out of field)
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P521R1
        , vpHex =
            "03ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        , vpError = Just CryptoError_PointCoordinatesInvalid -- x > p (high bits set)
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P521R1
        , vpHex =
            "02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003"
        , vpError = Just CryptoError_PointCoordinatesInvalid -- x = 3 non-residue
        }
    , VectorPoint
        { vpCurve = CurveCompressed ECC.Curve_P521R1
        , vpHex =
            "06000ce5c207335134567026063743df82c1b551a009cf616471f0e23fa9767a50cc7f8771ef13a65c49ce7e1cd1ac3ad721dcc3ddd35f98ae5d380a0832f87a9f0ca4012914911d6bea7f3c481d694fb1645be27c7b66b09b28e261f8030b3fb8206f6a95f6ad73db755765b64f592a799234f8f451cb787abe95b1a54991a799ad0d69da"
        , vpError = Just CryptoError_PointFormatInvalid -- hybrid unsupported
        }
    ]

vpEncodedPoint :: VectorPoint curve -> ByteString
vpEncodedPoint = unhex . vpHex

-- Wycheproof ecdh_secp256r1_ecpoint_test.json, tcIds 1 and 3 (uncompressed
-- and compressed peer public keys).
vectorsECDH :: [(ByteString, ByteString, ByteString)]
vectorsECDH =
    [
        ( "0612465c89a023ab17855b0a6bcebfd3febb53aef84138647b5352e02c10c346"
        , "0462d5bd3372af75fe85a040715d0f502428e07046868b0bfdfa61d731afe44f26ac333a93a9e70a81cd5a95b5bf8d13990eb741c8c38872b4a07d275a014e30cf"
        , "53020d908b0219328b658b525f26780e3ae12bcd952bb25a93bc0895e1714285"
        )
    ,
        ( "0612465c89a023ab17855b0a6bcebfd3febb53aef84138647b5352e02c10c346"
        , "0362d5bd3372af75fe85a040715d0f502428e07046868b0bfdfa61d731afe44f26"
        , "53020d908b0219328b658b525f26780e3ae12bcd952bb25a93bc0895e1714285"
        )
    ,
        ( "0a0d622a47e48f6bc1038ace438c6f528aa00ad2bd1da5f13ee46bf5f633d71a"
        , "0458fd4168a87795603e2b04390285bdca6e57de6027fe211dd9d25e2212d29e62080d36bd224d7405509295eed02a17150e03b314f96da37445b0d1d29377d12c"
        , "0000000000000000000000000000000000000000000000000000000000000000"
        )
    ,
        ( "0a0d622a47e48f6bc1038ace438c6f528aa00ad2bd1da5f13ee46bf5f633d71a"
        , "0258fd4168a87795603e2b04390285bdca6e57de6027fe211dd9d25e2212d29e62"
        , "0000000000000000000000000000000000000000000000000000000000000000"
        )
    ]

-- SEC 2 base points and existing KATs: (curve, uncompressed hex, compressed hex).
vectorsCompressedPairs :: [(CurveCompressed, ByteString, ByteString)]
vectorsCompressedPairs =
    [
        ( CurveCompressed ECC.Curve_P256R1
        , "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        , "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        )
    ,
        ( CurveCompressed ECC.Curve_P256R1
        , "0408edd7b50085a952172228aca391beebe9ba942a0ae9eb15bcc8d50795d1a5505221c7b9b3bb4310f165fc3ac3114339db8170ceae6697e0f9736698b33551b8"
        , "0208edd7b50085a952172228aca391beebe9ba942a0ae9eb15bcc8d50795d1a550"
        )
    ,
        ( CurveCompressed ECC.Curve_P256R1
        , "0400d7fc4050dfe73475502d5d1fadc105d7725508f48da2cd4729bf191fd6490a0001a16f417a27530e756efeb4a228f02db878072b9f833e99a2821d85fa78fc"
        , "0200d7fc4050dfe73475502d5d1fadc105d7725508f48da2cd4729bf191fd6490a"
        )
    ,
        ( CurveCompressed ECC.Curve_P384R1
        , "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
        , "03aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
        )
    ,
        ( CurveCompressed ECC.Curve_P384R1
        , "0409281a103fb1773445e16eec86adb095e32928ccc9c806bd210c649712813bdb6cab40163a8cb163b578ea8dda5eb32cfb5208ebf0d31a6c590fa92f5a61f32dbc0d518b166ea5a9adf9dd21c1bd09932ca21c6a5725ca89542ac57b6a9eca6f"
        , "0309281a103fb1773445e16eec86adb095e32928ccc9c806bd210c649712813bdb6cab40163a8cb163b578ea8dda5eb32c"
        )
    ,
        ( CurveCompressed ECC.Curve_P384R1
        , "04000836bf09614bf5b3c0ffe9b0822a2cc109a90b13d4d3510ce14f766e7d90875ec4bc8d6bee11fc1fdf97473a67884c00b1e2685367bdb846c95181b0f35a35cfbee04451122cc55a1e363acaa6c002e71b0b6ff7d0f5dc830a32f0e5086189"
        , "03000836bf09614bf5b3c0ffe9b0822a2cc109a90b13d4d3510ce14f766e7d90875ec4bc8d6bee11fc1fdf97473a67884c"
        )
    ,
        ( CurveCompressed ECC.Curve_P521R1
        , "0400c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650"
        , "0200c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66"
        )
    ,
        ( CurveCompressed ECC.Curve_P521R1
        , "04000ce5c207335134567026063743df82c1b551a009cf616471f0e23fa9767a50cc7f8771ef13a65c49ce7e1cd1ac3ad721dcc3ddd35f98ae5d380a0832f87a9f0ca4012914911d6bea7f3c481d694fb1645be27c7b66b09b28e261f8030b3fb8206f6a95f6ad73db755765b64f592a799234f8f451cb787abe95b1a54991a799ad0d69da"
        , "02000ce5c207335134567026063743df82c1b551a009cf616471f0e23fa9767a50cc7f8771ef13a65c49ce7e1cd1ac3ad721dcc3ddd35f98ae5d380a0832f87a9f0ca4"
        )
    ,
        ( CurveCompressed ECC.Curve_P521R1
        , "04003a5e6c1ce3a6a323757005da17b357db991bd1ad835e6201411f458b5c2edb3c66786b727b7e15fbad7dd74a4b0eb542183b5242e5952061cb85e7229353eb0dc300aac2dbd5232d582481ba7a59a993eb04c4466a1b17ba0015b65c616ce8703e70880969d8d58e633acb29c3ca017eb1b88649387b867466090ce1a57c2b4f8376bb"
        , "03003a5e6c1ce3a6a323757005da17b357db991bd1ad835e6201411f458b5c2edb3c66786b727b7e15fbad7dd74a4b0eb542183b5242e5952061cb85e7229353eb0dc3"
        )
    ]

doCompressedPairTest :: Show p => p -> (CurveCompressed, ByteString, ByteString) -> Spec
doCompressedPairTest i (CurveCompressed curve, uncompHex, compHex) =
    it (show i) $ do
        let prx = Just curve
            uncomp = unhex uncompHex
            comp = unhex compHex
            pUncomp = throwCryptoError $ ECC.decodePoint prx uncomp
            pComp = throwCryptoError $ ECC.decodePointCompressed prx comp
        (pComp == pUncomp) `shouldBe` True
        ECC.encodePointCompressed prx pUncomp `shouldBe` comp
        ECC.encodePoint prx pComp `shouldBe` uncomp

unhex :: ByteString -> ByteString
unhex = fromRight (error "unhex") . convertFromBase Base16

doECDHTest :: Show p => p -> (ByteString, ByteString, ByteString) -> Spec
doECDHTest i (priv, pub, shared) =
    it (show i) $
        (convert <$> ECC.ecdh prx sk pk) `shouldBe` CryptoPassed (unhex shared)
  where
    prx = Just ECC.Curve_P256R1
    sk = throwCryptoError $ ECC.decodeScalar prx (unhex priv)
    -- Wycheproof gives the peer key in either SEC 1 form
    pk = throwCryptoError $ decodePeerKey (unhex pub)
    decodePeerKey bs = case B.uncons bs of
        Just (tag, _) | tag == 2 || tag == 3 -> ECC.decodePointCompressed prx bs
        _ -> ECC.decodePoint prx bs

cryptoError :: CryptoFailable a -> Maybe CryptoError
cryptoError = onCryptoFailure Just (const Nothing)

doPointDecodeTest :: Show p => p -> VectorPoint Curve -> Spec
doPointDecodeTest i vector =
    case vpCurve vector of
        Curve curve ->
            let prx = Just curve -- using Maybe as Proxy
             in it
                    (show i)
                    ( cryptoError (ECC.decodePoint prx $ vpEncodedPoint vector)
                        `shouldBe` vpError vector
                    )

-- what decodePoint, which takes the uncompressed form only, says to each
-- compressed-form vector
decodeAsUncompressed :: VectorPoint CurveCompressed -> Maybe CryptoError
decodeAsUncompressed vector = case vpCurve vector of
    CurveCompressed curve ->
        cryptoError (ECC.decodePoint (Just curve) $ vpEncodedPoint vector)

doPointDecodeCompressedTest :: Show p => p -> VectorPoint CurveCompressed -> Spec
doPointDecodeCompressedTest i vector =
    case vpCurve vector of
        CurveCompressed curve ->
            let prx = Just curve -- using Maybe as Proxy
             in it
                    (show i)
                    ( cryptoError
                        (ECC.decodePointCompressed prx $ vpEncodedPoint vector)
                        `shouldBe` vpError vector
                    )

doWeakPointECDHTest :: Show p => p -> VectorPoint Curve -> Spec
doWeakPointECDHTest i vector =
    case vpCurve vector of
        Curve curve -> it (show i) $ do
            let prx = Just curve -- using Maybe as Proxy
                public = throwCryptoError $ ECC.decodePoint prx $ vpEncodedPoint vector
            keyPair <- ECC.curveGenerateKeyPair prx
            cryptoError (ECC.ecdh prx (ECC.keypairGetPrivate keyPair) public)
                `shouldBe` vpError vector

isScalar :: ECC.EllipticCurveBasepointArith curve => Maybe curve -> Bool
isScalar prx = case ECC.scalarFromInteger prx (-1) of
    CryptoPassed _ -> True
    CryptoFailed _ -> False

spec :: Spec
spec = do
    describe "decodePoint" $ do
        zipWithM_ doPointDecodeTest [katZero ..] vectorsPoint
        it "refuses the compressed form with CryptoError_PointFormatInvalid" $
            [ vpHex v
            | v <- vectorsPointCompressed
            , decodeAsUncompressed v /= Just CryptoError_PointFormatInvalid
            ]
                `shouldBe` []
    describe "decodePointCompressed" $
        zipWithM_ doPointDecodeCompressedTest [katZero ..] vectorsPointCompressed
    describe "point compression KATs" $
        zipWithM_ doCompressedPairTest [katZero ..] vectorsCompressedPairs
    describe "ECDH KATs" $ zipWithM_ doECDHTest [katZero ..] vectorsECDH
    describe "ECDH weak points" $
        sequence_ $
            zipWith doWeakPointECDHTest [katZero ..] vectorsWeakPoint
    it "scalarFromInteger refuses a negative number" $ do
        isScalar (Just ECC.Curve_P256R1) `shouldBe` False
        isScalar (Just ECC.Curve_P384R1) `shouldBe` False
        isScalar (Just ECC.Curve_P521R1) `shouldBe` False
    describe "property" $ do
        prop "decodePoint.encodePoint==id" $ \testDRG (Curve curve) ->
            let prx = Just curve -- using Maybe as Proxy
                keyPair = withTestDRG testDRG $ ECC.curveGenerateKeyPair prx
                p1 = ECC.keypairGetPublic keyPair
                bs = ECC.encodePoint prx p1 :: ByteString
                p2 = ECC.decodePoint prx bs
             in CryptoPassed p1 == p2
        prop "decodePointCompressed.encodePointCompressed==id" $
            \testDRG (CurveCompressed curve) ->
                let prx = Just curve -- using Maybe as Proxy
                    keyPair = withTestDRG testDRG $ ECC.curveGenerateKeyPair prx
                    p1 = ECC.keypairGetPublic keyPair
                    bs = ECC.encodePointCompressed prx p1 :: ByteString
                    p2 = ECC.decodePointCompressed prx bs
                 in CryptoPassed p1 == p2
        prop "compressed encoding has SEC 1 length and negation flips parity" $ \testDRG ->
            let check
                    :: (ECC.EllipticCurveArith c, ECC.EllipticCurveSec1PointCompression c)
                    => Int -> c -> Bool
                check expectedLen curve =
                    let prx = Just curve
                        keyPair = withTestDRG testDRG $ ECC.curveGenerateKeyPair prx
                        p = ECC.keypairGetPublic keyPair
                        negP = ECC.pointNegate prx p
                        c1 = ECC.encodePointCompressed prx p :: ByteString
                        c2 = ECC.encodePointCompressed prx negP :: ByteString
                        tag1 = B.index c1 0
                        tag2 = B.index c2 0
                     in B.length c1 == expectedLen
                            && B.length c2 == expectedLen
                            && (tag1 == 2 || tag1 == 3)
                            && tag2 == (5 - tag1)
                            && B.drop 1 c1 == B.drop 1 c2
                            && ECC.decodePointCompressed prx c1 == CryptoPassed p
                            && ECC.decodePointCompressed prx c2 == CryptoPassed negP
             in check 33 ECC.Curve_P256R1
                    && check 49 ECC.Curve_P384R1
                    && check 67 ECC.Curve_P521R1
        prop "each decoder refuses the other form" $
            \testDRG (CurveCompressed curve) ->
                let prx = Just curve -- using Maybe as Proxy
                    keyPair = withTestDRG testDRG $ ECC.curveGenerateKeyPair prx
                    p = ECC.keypairGetPublic keyPair
                    uncompressed = ECC.encodePoint prx p :: ByteString
                    compressed = ECC.encodePointCompressed prx p :: ByteString
                 in cryptoError (ECC.decodePoint prx compressed)
                        == Just CryptoError_PointFormatInvalid
                        && cryptoError (ECC.decodePointCompressed prx uncompressed)
                        == Just CryptoError_PointFormatInvalid
        -- one encoding per point: zero padding inside a coordinate, or an
        -- odd total length, used to decode on P-384 and P-521
        prop "each decoder refuses padded or truncated coordinates" $ \testDRG ->
            let check :: ECC.EllipticCurve c => c -> Bool
                check curve =
                    let prx = Just curve -- using Maybe as Proxy
                        keyPair = withTestDRG testDRG $ ECC.curveGenerateKeyPair prx
                        bs = ECC.encodePoint prx (ECC.keypairGetPublic keyPair) :: ByteString
                        size = (B.length bs - 1) `div` 2
                        (x, y) = B.splitAt size (B.drop 1 bs)
                        bad =
                            [ B.concat ["\4\0", x, "\0", y]
                            , B.concat ["\4", x, "\0", y]
                            , B.init bs
                            , bs `B.snoc` 0
                            ]
                     in all (isLeft' . ECC.decodePoint prx) bad
                checkCompressed :: ECC.EllipticCurveSec1PointCompression c => c -> Bool
                checkCompressed curve =
                    let prx = Just curve
                        keyPair = withTestDRG testDRG $ ECC.curveGenerateKeyPair prx
                        bs = ECC.encodePointCompressed prx (ECC.keypairGetPublic keyPair) :: ByteString
                        (tag, x) = B.splitAt 1 bs
                        bad =
                            [ B.concat [tag, "\0", x]
                            , B.init bs
                            , bs `B.snoc` 0
                            , tag
                            ]
                     in all (isLeft' . ECC.decodePointCompressed prx) bad
                isLeft' r = case r of CryptoFailed _ -> True; CryptoPassed _ -> False
             in check ECC.Curve_P256R1
                    && check ECC.Curve_P384R1
                    && check ECC.Curve_P521R1
                    && checkCompressed ECC.Curve_P256R1
                    && checkCompressed ECC.Curve_P384R1
                    && checkCompressed ECC.Curve_P521R1
        modifyMaxSuccess (const 20) $ prop "ECDH commutes" $ \testDRG (Curve curve) ->
            let prx = Just curve -- using Maybe as Proxy
                (alice, bob) =
                    withTestDRG testDRG $
                        (,)
                            <$> ECC.curveGenerateKeyPair prx
                            <*> ECC.curveGenerateKeyPair prx
                aliceShared = ECC.ecdh prx (ECC.keypairGetPrivate alice) (ECC.keypairGetPublic bob)
                bobShared = ECC.ecdh prx (ECC.keypairGetPrivate bob) (ECC.keypairGetPublic alice)
                aliceShared' = ECC.ecdhRaw prx (ECC.keypairGetPrivate alice) (ECC.keypairGetPublic bob)
                bobShared' = ECC.ecdhRaw prx (ECC.keypairGetPrivate bob) (ECC.keypairGetPublic alice)
             in aliceShared == bobShared
                    && aliceShared == CryptoPassed aliceShared'
                    && bobShared == CryptoPassed bobShared'
        prop "decodeScalar.encodeScalar==id" $ \testDRG (CurveArith curve) ->
            let prx = Just curve -- using Maybe as Proxy
                s1 = withTestDRG testDRG $ ECC.curveGenerateScalar prx
                bs = ECC.encodeScalar prx s1 :: ByteString
                s2 = ECC.decodeScalar prx bs
             in CryptoPassed s1 == s2
        prop "scalarFromInteger.scalarToInteger==id" $ \testDRG (CurveArith curve) ->
            let prx = Just curve -- using Maybe as Proxy
                s1 = withTestDRG testDRG $ ECC.curveGenerateScalar prx
                bs = ECC.scalarToInteger prx s1
                s2 = ECC.scalarFromInteger prx bs
             in CryptoPassed s1 == s2
        modifyMaxSuccess (const 20) $ prop "(a + b).P = a.P + b.P" $ \testDRG (CurveArith curve) ->
            let prx = Just curve -- using Maybe as Proxy
                (s, a, b) =
                    withTestDRG testDRG $
                        (,,)
                            <$> ECC.curveGenerateScalar prx
                            <*> ECC.curveGenerateScalar prx
                            <*> ECC.curveGenerateScalar prx
                p = ECC.pointBaseSmul prx s
             in ECC.pointSmul prx (ECC.scalarAdd prx a b) p
                    == ECC.pointAdd prx (ECC.pointSmul prx a p) (ECC.pointSmul prx b p)
        modifyMaxSuccess (const 20) $ prop "(a * b).P = a.(b.P)" $ \testDRG (CurveArith curve) ->
            let prx = Just curve -- using Maybe as Proxy
                (s, a, b) =
                    withTestDRG testDRG $
                        (,,)
                            <$> ECC.curveGenerateScalar prx
                            <*> ECC.curveGenerateScalar prx
                            <*> ECC.curveGenerateScalar prx
                p = ECC.pointBaseSmul prx s
             in ECC.pointSmul prx (ECC.scalarMul prx a b) p
                    == ECC.pointSmul prx a (ECC.pointSmul prx b p)
