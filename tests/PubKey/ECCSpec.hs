-- The binary curves are deprecated and still supported, so the tests
-- that hold them to their behaviour name them on purpose.
{-# OPTIONS_GHC -Wno-deprecations #-}
{-# LANGUAGE OverloadedStrings #-}

module PubKey.ECCSpec (spec) where

import Crypto.Error (CryptoError (..), CryptoFailable (..))
import Crypto.Number.Basic (numBits)
import Crypto.Number.F2m (addF2m, mulF2m, squareF2m)
import Crypto.Number.Serialize (i2ospOf_)
import qualified Crypto.PubKey.ECC.DH as ECDH
import qualified Crypto.PubKey.ECC.Prim as ECC
import qualified Crypto.PubKey.ECC.Types as ECC
import Data.Bits (shiftL, testBit)
import qualified Data.ByteString as B

import Imports

instance Arbitrary ECC.Curve where
    arbitrary =
        ECC.getCurveByName
            <$> elements
                [ ECC.SEC_p112r1
                , ECC.SEC_p112r2
                , ECC.SEC_p128r1
                , ECC.SEC_p128r2
                , ECC.SEC_p160k1
                , ECC.SEC_p160r1
                , ECC.SEC_p160r2
                , ECC.SEC_p192k1
                , ECC.SEC_p192r1
                , ECC.SEC_p224k1
                , ECC.SEC_p224r1
                , ECC.SEC_p256k1
                , ECC.SEC_p256r1
                , ECC.SEC_p384r1
                , ECC.SEC_p521r1
                , ECC.SEC_t113r1
                , ECC.SEC_t113r2
                , ECC.SEC_t131r1
                , ECC.SEC_t131r2
                , ECC.SEC_t163k1
                , ECC.SEC_t163r1
                , ECC.SEC_t163r2
                , ECC.SEC_t193r1
                , ECC.SEC_t193r2
                , ECC.SEC_t233k1
                , ECC.SEC_t233r1
                , ECC.SEC_t239k1
                , ECC.SEC_t283k1
                , ECC.SEC_t283r1
                , ECC.SEC_t409k1
                , ECC.SEC_t409r1
                , ECC.SEC_t571k1
                , ECC.SEC_t571r1
                ]

data VectorPoint = VectorPoint
    { curve :: ECC.Curve
    , x :: Integer
    , y :: Integer
    , valid :: Bool
    }

vectorsPoint :: [VectorPoint]
vectorsPoint =
    [ VectorPoint
        { curve = ECC.getCurveByName ECC.SEC_p192r1
        , x = 0x491c0c4761b0a4a147b5e4ce03a531546644f5d1e3d05e57
        , y = 0x6fa5addd47c5d6be3933fbff88f57a6c8ca0232c471965de
        , valid = False -- point not on curve
        }
    , VectorPoint
        { curve = ECC.getCurveByName ECC.SEC_p192r1
        , x = 0x646c22e8aa5f7833390e0399155ac198ae42470bba4fc834
        , y = 0x8d4afcfffd80e69a4d180178b37c44572495b7b267ee32a9
        , valid = True
        }
    , VectorPoint
        { curve = ECC.getCurveByName ECC.SEC_p192r1
        , x = 0x4c6b9ea0dec92ecfff7799470be6a2277b9169daf45d54bb
        , y = 0xf0eab42826704f51b26ae98036e83230becb639dd1964627
        , valid = False -- point not on curve
        }
    , VectorPoint
        { curve = ECC.getCurveByName ECC.SEC_p192r1
        , x = 0x0673c8bb717b055c3d6f55c06acfcfb7260361ed3ec0f414
        , y = 0xba8b172826eb0b854026968d2338a180450a27906f6eddea
        , valid = True
        }
    , VectorPoint
        { curve = ECC.getCurveByName ECC.SEC_p192r1
        , x = 0x82c949295156192df0b52480e38c810751ac570daec460a3
        , y = 0x200057ada615c80b8ff256ce8d47f2562b74a438f1921ac3
        , valid = False -- point not on curve
        }
    , VectorPoint
        { curve = ECC.getCurveByName ECC.SEC_p192r1
        , x = 0x284fbaa76ce0faae2ca4867d01092fa1ace5724cd12c8dd0
        , y = 0xe42af3dbf3206be3fcbcc3a7ccaf60c73dc29e7bb9b44fca
        , valid = True
        }
    , VectorPoint
        { curve = ECC.getCurveByName ECC.SEC_p192r1
        , x = 0x1b574acd4fb0f60dde3e3b5f3f0e94211f95112e43cba6fd2
        , y = 0xbcc1b8a770f01a22e84d7f14e44932ffe094d8e3b1e6ac26
        , valid = False -- x or y out of range
        }
    , VectorPoint
        { curve = ECC.getCurveByName ECC.SEC_p192r1
        , x = 0x16ba109f1f1bb44e0d05b80181c03412ea764a59601d17e9f
        , y = 0x0569a843dbb4e287db420d6b9fe30cd7b5d578b052315f56
        , valid = False -- x or y out of range
        }
    , VectorPoint
        { curve = ECC.getCurveByName ECC.SEC_p192r1
        , x = 0x1333308a7c833ede5189d25ea3525919c9bd16370d904938d
        , y = 0xb10fd01d67df75ff9b726c700c1b50596c9f0766ea56f80e
        , valid = False -- x or y out of range
        }
    , VectorPoint
        { curve = ECC.getCurveByName ECC.SEC_p192r1
        , x = 0x9671ec444cff24c8a5be80b018fa505ed6109a731e88c91a
        , y = 0xfe79dae23008e46bf4230c895aab261a95845a77f06d0655
        , valid = True
        }
    , VectorPoint
        { curve = ECC.getCurveByName ECC.SEC_p192r1
        , x = 0x158e8b6f0b14216bc52fe8897b4305d870ede70436a96741d
        , y = 0xfb3f970b19a313571a1a23be310923f85acc1cab0a157cbd
        , valid = False -- x or y out of range
        }
    , VectorPoint
        { curve = ECC.getCurveByName ECC.SEC_p192r1
        , x = 0xace95b650c08f73dbb4fa7b4bbdebd6b809a25b28ed135ef
        , y = 0xe9b8679404166d1329dd539ad52aad9a1b6681f5f26bb9aa
        , valid = False -- point not on curve
        }
    ]

doPointValidTest :: Show a => a -> VectorPoint -> Spec
doPointValidTest i vector =
    it
        (show i)
        ( ECC.isPointValid (curve vector) (ECC.Point (x vector) (y vector))
            `shouldBe` valid vector
        )

arbitraryPoint :: ECC.Curve -> Gen ECC.Point
arbitraryPoint aCurve =
    frequency [(5, return ECC.PointO), (95, pointGen)]
  where
    n = ECC.ecc_n (ECC.common_curve aCurve)
    pointGen = ECC.pointBaseMul aCurve <$> choose (1, n - 1)

-- | P-256 is the one curve here with a C implementation, and multiplication
-- on it is about to be routed to that.  The properties below cover scalars
-- QuickCheck draws; these are the values at the edges of what a
-- multiplication has to answer for, and the shapes that signature
-- verification uses.
p256Tests :: Spec
p256Tests =
    describe "P-256" $ do
        it "the whole order takes a point to infinity" $
            ECC.pointMul p256curve order g `shouldBe` ECC.PointO
        it "one past the order is one" $
            ECC.pointMul p256curve (order + 1) g `shouldBe` g
        it "a negative scalar is the negation of the positive one" $ do
            ECC.pointMul p256curve (-1) g `shouldBe` ECC.pointNegate p256curve g
            ECC.pointMul p256curve (-7) g
                `shouldBe` ECC.pointNegate p256curve (ECC.pointMul p256curve 7 g)
        it "a scalar past the order wraps" $
            ECC.pointMul p256curve (3 * order + 11) g `shouldBe` ECC.pointMul p256curve 11 g
        it "a scalar wraps on either side of what 256 bits hold" $ do
            -- the order is under 2^256 and twice it is over, so these are the
            -- values around the boundary of a fixed-width reduction
            ECC.pointMul p256curve (order - 1) g
                `shouldBe` ECC.pointNegate p256curve g
            ECC.pointMul p256curve (2 ^ (256 :: Int) - 1) g
                `shouldBe` ECC.pointMul p256curve ((2 ^ (256 :: Int) - 1) `mod` order) g
            ECC.pointMul p256curve (2 ^ (256 :: Int)) g
                `shouldBe` ECC.pointMul p256curve (2 ^ (256 :: Int) `mod` order) g
            ECC.pointMul p256curve (2 * order) g `shouldBe` ECC.PointO
            ECC.pointMul p256curve (2 * order + 3) g `shouldBe` ECC.pointMul p256curve 3 g
        it "zero and the point at infinity give infinity" $ do
            ECC.pointMul p256curve 0 g `shouldBe` ECC.PointO
            ECC.pointMul p256curve 5 ECC.PointO `shouldBe` ECC.PointO
        it "multiplying a point that is not on the p256curve is unchanged" $
            -- the C implementation has no answer for these, so they stay with
            -- the generic code; this pins what that answers
            ECC.pointMul p256curve 5 offCurve
                `shouldBe` ECC.pointMul p256curve 5 offCurve
        it "the arithmetic modulo the order is the plain one" $ do
            -- the C implementation takes 256 bits and the order is under
            -- that, so these cross both the reduction and the fallback
            let pairs =
                    [ (0, 0)
                    , (0, 7)
                    , (1, order - 1)
                    , (order - 1, order - 1)
                    , (order, order)
                    , (order + 1, 2)
                    , (2 ^ (256 :: Int) - 1, 2 ^ (256 :: Int) - 1)
                    , (2 ^ (256 :: Int), 3)
                    , (2 ^ (300 :: Int) + 5, 2 ^ (256 :: Int) + 9)
                    , (-3, 5)
                    , (3, -5)
                    ]
            [ (a, b)
              | (a, b) <- pairs
              , ECC.scalarAdd p256curve a b /= (a + b) `mod` order
                    || ECC.scalarMul p256curve a b /= (a * b) `mod` order
              ]
                `shouldBe` []
        it "two muls is the sum of the muls, base point either side" $ do
            ECC.pointAddTwoMuls p256curve 3 g 5 q
                `shouldBe` ECC.pointAdd
                    p256curve
                    (ECC.pointMul p256curve 3 g)
                    (ECC.pointMul p256curve 5 q)
            ECC.pointAddTwoMuls p256curve 5 q 3 g
                `shouldBe` ECC.pointAdd
                    p256curve
                    (ECC.pointMul p256curve 5 q)
                    (ECC.pointMul p256curve 3 g)
            ECC.pointAddTwoMuls p256curve order g 5 q `shouldBe` ECC.pointMul p256curve 5 q
  where
    p256curve = ECC.getCurveByName ECC.SEC_p256r1
    order = ECC.ecc_n (ECC.common_curve p256curve)
    g = ECC.ecc_g (ECC.common_curve p256curve)
    q = ECC.pointMul p256curve 0x2a3f1c9e g
    offCurve = ECC.Point 1 1

-- | Multiplication the long way, out of the affine addition and doubling,
-- for the fast one to be held to.
doubleAndAdd :: ECC.Curve -> Integer -> ECC.Point -> ECC.Point
doubleAndAdd c k q = go (numBits k - 1) ECC.PointO
  where
    go i acc
        | i < 0 = acc
        | testBit k i = go (i - 1) (ECC.pointAdd c (ECC.pointDouble c acc) q)
        | otherwise = go (i - 1) (ECC.pointDouble c acc)

-- | A scalar multiplication over a prime field walks the bits of the scalar,
-- and what it does at a bit that is set differs from what it does at one that
-- is not.  These are the scalars where that difference is starkest -- one bit
-- set, every bit set, alternating bits -- and what they pin is that all of
-- them still come out right.
weightTests :: Spec
weightTests = describe "scalars of every weight" $ do
    check "P-384" ECC.SEC_p384r1
    check "P-521" ECC.SEC_p521r1
  where
    check name curveName = describe name $ do
        it "answers the same for a point that is not the base one" $
            -- the base point has a table of its own, and everything else
            -- goes the long way round; both have to come out the same
            [ k
            | k <- [1, 2, 3, 15, 16, 17, n - 1, n, n + 1]
            , ECC.pointMul c k other /= doubleAndAdd c k other
            ]
                `shouldBe` []
        it "adding two scalars is adding their multiples" $
            [ (a, b)
            | (a, b) <- pairs
            , ECC.pointMul c (a + b) g
                /= ECC.pointAdd c (ECC.pointMul c a g) (ECC.pointMul c b g)
            ]
                `shouldBe` []
      where
        c = ECC.getCurveByName curveName
        n = ECC.ecc_n (ECC.common_curve c)
        g = ECC.ecc_g (ECC.common_curve c)
        other = ECC.pointMul c 5 g
        bits = numBits n
        ones k = 2 ^ k - 1
        alternating k = sum [2 ^ i | i <- [0, 2 .. k]]
        pairs =
            [ (1, 1)
            , (2 ^ (bits - 2), 1)
            , (ones (bits - 2), 1)
            , (alternating (bits - 2), 3)
            , (ones (bits - 2), alternating (bits - 2))
            , (n - 1, n - 1)
            , -- twice the width of the order and more, which is what
              -- recovering a public key hands to a multiplication
              (n * n, 3)
            , (n * n * n, alternating (bits - 2))
            ]

-- | The curves over a binary field, whose multiplication is its own.  The
-- point with no x is on every one of them -- y^2 = b has a root, since
-- squaring is a bijection there -- and it is its own negation, so doubling it
-- reaches infinity, which is the shape a multiplication is most likely to get
-- wrong.
binaryTests :: Spec
binaryTests = describe "binary curves" $ mapM_ check names
  where
    names = [ECC.SEC_t113r1, ECC.SEC_t163k1, ECC.SEC_t233r1, ECC.SEC_t283k1]
    check name = describe (show name) $ do
        it "agrees with a double-and-add at the edges" $
            [k | k <- scalars, ECC.pointMul c k g /= doubleAndAdd c k g]
                `shouldBe` []
        it "answers for the point of order two" $ do
            ECC.isPointValid c two `shouldBe` True
            ECC.pointMul c 1 two `shouldBe` two
            ECC.pointMul c 2 two `shouldBe` ECC.PointO
            ECC.pointMul c 3 two `shouldBe` two
            ECC.pointMul c (2 * order) two `shouldBe` ECC.PointO
        it "agrees with a double-and-add from the point of order two" $
            [k | k <- take 6 scalars, ECC.pointMul c k two /= doubleAndAdd c k two]
                `shouldBe` []
      where
        c = ECC.getCurveByName name
        cc = ECC.common_curve c
        order = ECC.ecc_n cc
        g = ECC.ecc_g cc
        fx = ECC.ecc_fx (case c of ECC.CurveF2m b -> b; _ -> error "not binary")
        -- the square root of b, which squaring being a bijection provides
        two = ECC.Point 0 (iterate (squareF2m fx) (ECC.ecc_b cc) !! (numBits fx - 2))
        scalars =
            [ 1
            , 2
            , 3
            , 15
            , 16
            , 17
            , order - 1
            , order
            , order + 1
            , 2 * order + 3
            , order * order
            ]

-- | Curves nobody named, whose numbers the C once took on trust.
customCurveTests :: Spec
customCurveTests = describe "custom curves" $ do
    it "a coefficient out of range is the one it is congruent to" $
        [ (name, d)
        | name <- [ECC.SEC_p192r1, ECC.SEC_p256r1, ECC.SEC_p384r1]
        , ECC.CurveFP (ECC.CurvePrime p cc) <- [ECC.getCurveByName name]
        , d <- [-p, p, p `shiftL` 600]
        , let other = ECC.CurveFP (ECC.CurvePrime p cc{ECC.ecc_a = ECC.ecc_a cc + d})
        , ECC.pointMul other 12345 (ECC.ecc_g cc)
            /= ECC.pointMul (ECC.getCurveByName name) 12345 (ECC.ecc_g cc)
        ]
            `shouldBe` []
    it "a negative coordinate is not on a binary curve" $
        ECC.isPointValid (ECC.getCurveByName ECC.SEC_t163k1) (ECC.Point (-1) 5)
            `shouldBe` False
    -- a degree that fills its words, and a second term close to the first
    it "binary multiplication agrees with addition for any polynomial" $
        [ (m, ts, k)
        | (m, ts) <-
            [ (64, [4, 3, 1])
            , (128, [7, 2, 1])
            , (127, [126])
            , (127, [64])
            , (127, [63])
            , (95, [84])
            , (100, [63])
            , (113, [9])
            ]
        , let fx = sum [1 `shiftL` t | t <- m : 0 : ts] :: Integer
              px = 0x123456789abcdef0fedcba987654321 `mod` (1 `shiftL` (m - 1))
              py = 0xfedcba9876543210123456789abcdef `mod` (1 `shiftL` (m - 1))
              mul = mulF2m fx
              x2 = mul px px
              b = foldr1 addF2m [mul py py, mul px py, mul px x2, x2]
              p = ECC.Point px py
              n = 1 `shiftL` m - 59
              c = ECC.CurveF2m (ECC.CurveBinary fx (ECC.CurveCommon 1 b p n 2))
        , (k, q) <- zip [1 .. 12] (iterate (ECC.pointAdd c p) p)
        , ECC.pointMul c k p /= q
        ]
            `shouldBe` []

-- | Order-2 points (with y == 0) on the named prime curves that have a
-- cofactor.
primeOrderTwoPoints :: [(ECC.CurveName, ECC.Point)]
primeOrderTwoPoints =
    [ (ECC.SEC_p112r2, ECC.Point 0xb1fd8de127d4656b573eb513984d 0)
    , (ECC.SEC_p128r2, ECC.Point 0xea1e91cc9229e872d1e910ce3edcb319 0)
    ]

primeOrderTwoTests :: Spec
primeOrderTwoTests =
    describe "prime curves with a point of order two" $
        mapM_ check primeOrderTwoPoints
  where
    check (name, two) = describe (show name) $ do
        it "negates the point of order two to itself" $
            ECC.pointNegate c two `shouldBe` two
        it "answers for the point of order two" $ do
            ECC.isPointValid c two `shouldBe` True
            ECC.pointMul c 1 two `shouldBe` two
            ECC.pointMul c 2 two `shouldBe` ECC.PointO
            ECC.pointMul c 3 two `shouldBe` two
            ECC.pointMul c (2 * order) two `shouldBe` ECC.PointO
        it "agrees with a double-and-add from the point of order two" $
            [k | k <- scalars, ECC.pointMul c k two /= doubleAndAdd c k two]
                `shouldBe` []
      where
        c = ECC.getCurveByName name
        order = ECC.ecc_n (ECC.common_curve c)
        scalars = [1, 2, 3, 15, 16, 17, order - 1, order, order + 1]

-- | Points that satisfy the curve equation but lie outside the subgroup the
-- base point generates.  One exists on every curve whose cofactor is not one,
-- and multiplying such a point by our private number gives a result that
-- depends on that number only through its residue modulo a small order, so
-- the other party learns those bits by offering the point and watching what
-- comes back.  An exchange has to refuse them.
--
-- On a binary curve the point with no x serves: y^2 = b has a root, since
-- squaring is a bijection there, and the point is its own negation, so its
-- order is two.  The two prime curves that have a cofactor are given by their
-- coordinates, found by walking x upwards until the curve equation has a root
-- and the point it names is outside the subgroup, and each also by its point
-- with y == 0, which has order two.
outOfSubgroup :: [(ECC.CurveName, ECC.Point)]
outOfSubgroup =
    [(name, orderTwo name) | name <- binaryNames]
        ++ [ (ECC.SEC_p112r2, ECC.Point 0x2 0xbe6aa4938ef7cfe6fe29595b6b00)
           , (ECC.SEC_p128r2, ECC.Point 0x1 0xcc7215732e64bd2ed528938cd8ef7b63)
           ]
        ++ primeOrderTwoPoints
  where
    binaryNames =
        [ ECC.SEC_t113r1
        , ECC.SEC_t113r2
        , ECC.SEC_t131r1
        , ECC.SEC_t131r2
        , ECC.SEC_t163k1
        , ECC.SEC_t163r1
        , ECC.SEC_t163r2
        , ECC.SEC_t193r1
        , ECC.SEC_t193r2
        , ECC.SEC_t233k1
        , ECC.SEC_t233r1
        , ECC.SEC_t239k1
        , ECC.SEC_t283k1
        , ECC.SEC_t283r1
        , ECC.SEC_t409k1
        , ECC.SEC_t409r1
        , ECC.SEC_t571k1
        , ECC.SEC_t571r1
        ]
    orderTwo name =
        let c = ECC.getCurveByName name
            cc = ECC.common_curve c
            fx = case c of
                ECC.CurveF2m bc -> ECC.ecc_fx bc
                _ -> error "orderTwo: not a binary curve"
         in ECC.Point 0 (iterate (squareF2m fx) (ECC.ecc_b cc) !! (numBits fx - 2))

subgroupTests :: Spec
subgroupTests =
    describe "public points outside the prime-order subgroup" $
        mapM_ check outOfSubgroup
  where
    -- either side of even, and either side of a number that needs more than
    -- one limb, since what leaks is the residue and nothing else
    privateNumbers = [2, 3, 100, 101, 3141592653589793238, 3141592653589793239]
    check (name, q) = describe (show name) $ do
        it "the point is on the curve" $
            ECC.isPointValid c q `shouldBe` True
        it "the base point does not generate it" $
            ECC.pointMul c (ECC.ecc_n (ECC.common_curve c)) q
                `shouldNotBe` ECC.PointO
        it "and an exchange refuses it, whatever the private number" $
            [ d
            | d <- privateNumbers
            , ECDH.tryGetShared c d q
                /= CryptoFailed CryptoError_PointSubgroupInvalid
            ]
                `shouldBe` []
        it "while a point the base point does generate is still accepted" $
            [d | d <- privateNumbers, not (passed (ECDH.tryGetShared c d peer))]
                `shouldBe` []
      where
        c = ECC.getCurveByName name
        cc = ECC.common_curve c
        -- what the other party would actually send: a multiple of the base
        -- point, and so inside the subgroup by construction
        peer = ECC.pointMul c 7 (ECC.ecc_g cc)
        passed (CryptoPassed _) = True
        passed (CryptoFailed _) = False

sec1PointCodecTests :: Spec
sec1PointCodecTests = describe "SEC 1 point encoding" $ do
    checkCurve ECC.SEC_p224k1 28 1
    checkCurve ECC.SEC_p224r1 28 1
    checkCurve ECC.SEC_p256r1 32 1
    checkCurve ECC.SEC_p384r1 48 1
    checkCurve ECC.SEC_p521r1 66 3
    it "refuses points outside the prime-order subgroup (compressed and uncompressed)" $
        [ (name, ECC.decodePoint c uncomp, ECC.decodePoint c comp)
        | (name, q) <- outOfSubgroup
        , let c = ECC.getCurveByName name
              uncomp = ECC.encodePoint c q :: ByteString
              comp = ECC.encodePointCompressed c q :: ByteString
        , ECC.decodePoint c uncomp /= CryptoFailed CryptoError_PointSubgroupInvalid
            || ECC.decodePoint c comp /= CryptoFailed CryptoError_PointSubgroupInvalid
        ]
            `shouldBe` []
    it "refuses the odd parity for prime-curve points with y == 0" $ do
        let checkZeroY name mlen x0 = do
                let c = ECC.getCurveByName name
                    pt = ECC.Point x0 0
                    x0Bytes = i2ospOf_ mlen x0 :: ByteString
                ECC.decodePoint c (B.cons 3 x0Bytes)
                    `shouldBe` CryptoFailed CryptoError_PointCoordinatesInvalid
                ECC.pointCompose c 0 x0 False `shouldBe` Just pt
                ECC.pointCompose c 0 x0 True `shouldBe` Nothing
        checkZeroY ECC.SEC_p112r2 14 0xb1fd8de127d4656b573eb513984d
        checkZeroY ECC.SEC_p128r2 16 0xea1e91cc9229e872d1e910ce3edcb319
    it "rejects out-of-field coordinates in prime-curve pointDecompose" $ do
        let c = ECC.getCurveByName ECC.SEC_p256r1
            p = case c of
                ECC.CurveFP (ECC.CurvePrime pr _) -> pr
                _ -> error "expected prime curve"
        ECC.pointDecompose c (ECC.Point (-1) 0) `shouldBe` Nothing
        ECC.pointDecompose c (ECC.Point 0 (-1)) `shouldBe` Nothing
        ECC.pointDecompose c (ECC.Point p 0) `shouldBe` Nothing
        ECC.pointDecompose c (ECC.Point 0 p) `shouldBe` Nothing
    it "handles binary-curve x == 0 parity and out-of-field x" $ do
        let c = ECC.getCurveByName ECC.SEC_t113r1
        ECC.decodePoint c (B.cons 2 (B.replicate 15 0))
            `shouldBe` CryptoFailed CryptoError_PointSubgroupInvalid
        ECC.decodePoint c (B.cons 3 (B.replicate 15 0))
            `shouldBe` CryptoFailed CryptoError_PointCoordinatesInvalid
        ECC.decodePoint c (B.cons 2 (B.cons 0x80 (B.replicate 14 0)))
            `shouldBe` CryptoFailed CryptoError_PointCoordinatesInvalid
        ECC.pointCompose c 0 0 True `shouldBe` Nothing
        ECC.pointCompose c 0 (-1) False `shouldBe` Nothing
        ECC.pointCompose c 0 (1 `shiftL` 113) False `shouldBe` Nothing
        ECC.pointDecompose c (ECC.Point (-1) 0) `shouldBe` Nothing
        ECC.pointDecompose c (ECC.Point 0 (-1)) `shouldBe` Nothing
        ECC.pointDecompose c (ECC.Point 1 (1 `shiftL` 113)) `shouldBe` Nothing
  where
    checkCurve name mlen nonResX = describe (show name) $ do
        let c = ECC.getCurveByName name
            g = ECC.ecc_g (ECC.common_curve c)
            negG = ECC.pointNegate c g
            gTag = case g of
                ECC.Point _ gy -> if odd gy then 3 else 2
                ECC.PointO -> error "expected non-infinity base point"
            p = case c of
                ECC.CurveFP (ECC.CurvePrime pr _) -> pr
                _ -> error "expected prime curve"
        it "roundtrips G and -G in uncompressed and compressed forms" $ do
            let uG = ECC.encodePoint c g :: ByteString
                cG = ECC.encodePointCompressed c g :: ByteString
                cNegG = ECC.encodePointCompressed c negG :: ByteString
            B.length uG `shouldBe` 1 + 2 * mlen
            B.length cG `shouldBe` 1 + mlen
            B.length cNegG `shouldBe` 1 + mlen
            B.index cG 0 `shouldBe` gTag
            B.index cNegG 0 `shouldBe` (5 - gTag)
            B.drop 1 cG `shouldBe` B.drop 1 cNegG
            ECC.decodePoint c uG `shouldBe` CryptoPassed g
            ECC.decodePoint c cG `shouldBe` CryptoPassed g
            ECC.decodePoint c cNegG `shouldBe` CryptoPassed negG
        it "rejects invalid sizes, tags, out-of-field x, and non-residues" $ do
            let pBytes = i2ospOf_ mlen p :: ByteString
                nonResBytes = i2ospOf_ mlen nonResX :: ByteString
            ECC.decodePoint c ("" :: ByteString)
                `shouldBe` CryptoFailed CryptoError_PointSizeInvalid
            ECC.decodePoint c ("\0" :: ByteString)
                `shouldBe` CryptoFailed CryptoError_PointFormatInvalid
            ECC.decodePoint c (B.cons 6 (pBytes `B.append` pBytes))
                `shouldBe` CryptoFailed CryptoError_PointFormatInvalid
            ECC.decodePoint c (B.cons 2 (B.drop 1 nonResBytes))
                `shouldBe` CryptoFailed CryptoError_PointSizeInvalid
            ECC.decodePoint c (B.cons 2 (B.cons 0 nonResBytes))
                `shouldBe` CryptoFailed CryptoError_PointSizeInvalid
            ECC.decodePoint c (B.cons 2 pBytes)
                `shouldBe` CryptoFailed CryptoError_PointCoordinatesInvalid
            ECC.decodePoint c (B.cons 3 pBytes)
                `shouldBe` CryptoFailed CryptoError_PointCoordinatesInvalid
            ECC.decodePoint c (B.cons 2 nonResBytes)
                `shouldBe` CryptoFailed CryptoError_PointCoordinatesInvalid
            ECC.decodePoint c (B.cons 3 nonResBytes)
                `shouldBe` CryptoFailed CryptoError_PointCoordinatesInvalid

spec :: Spec
spec = do
    describe "valid-point" $ zipWithM_ doPointValidTest [katZero ..] vectorsPoint
    p256Tests
    weightTests
    binaryTests
    customCurveTests
    primeOrderTwoTests
    subgroupTests
    sec1PointCodecTests
    modifyMaxSuccess (const 20) $
        describe "property" $ do
            prop "sec1-encode-decode-roundtrip" $ \aCurve (QAInteger k) ->
                let n = ECC.ecc_n (ECC.common_curve aCurve)
                    k' = 1 + k `mod` (n - 1)
                    pt = ECC.pointBaseMul aCurve k'
                    u = ECC.encodePoint aCurve pt :: ByteString
                    c = ECC.encodePointCompressed aCurve pt :: ByteString
                 in propertyHold
                        [ eqTest "uncompressed" (CryptoPassed pt) (ECC.decodePoint aCurve u)
                        , eqTest "compressed" (CryptoPassed pt) (ECC.decodePoint aCurve c)
                        ]
            prop "point-add" $ \aCurve (QAInteger r1) (QAInteger r2) ->
                let curveN = ECC.ecc_n . ECC.common_curve $ aCurve
                    curveGen = ECC.ecc_g . ECC.common_curve $ aCurve
                    p1 = ECC.pointMul aCurve r1 curveGen
                    p2 = ECC.pointMul aCurve r2 curveGen
                    pR = ECC.pointMul aCurve ((r1 + r2) `mod` curveN) curveGen
                 in pR `propertyEq` ECC.pointAdd aCurve p1 p2
            prop "point-negate-add" $ \aCurve -> do
                p <- arbitraryPoint aCurve
                let o = ECC.pointAdd aCurve p (ECC.pointNegate aCurve p)
                return $ ECC.PointO `propertyEq` o
            prop "point-negate-negate" $ \aCurve -> do
                p <- arbitraryPoint aCurve
                return $ p `propertyEq` ECC.pointNegate aCurve (ECC.pointNegate aCurve p)
            prop "point-mul-mul" $ \aCurve (QAInteger n1) (QAInteger n2) -> do
                p <- arbitraryPoint aCurve
                let pRes = ECC.pointMul aCurve (n1 * n2) p
                let pDef = ECC.pointMul aCurve n1 (ECC.pointMul aCurve n2 p)
                return $ pRes `propertyEq` pDef
            prop "point-mul-matches-double-and-add" $ \aCurve (QAInteger k) ->
                let n = ECC.ecc_n (ECC.common_curve aCurve)
                    g = ECC.ecc_g (ECC.common_curve aCurve)
                    k' = 1 + k `mod` (n - 1)
                 in ECC.pointMul aCurve k' g == doubleAndAdd aCurve k' g
            prop "scalar-arithmetic" $ \aCurve (QAInteger n1) (QAInteger n2) ->
                let n = ECC.ecc_n (ECC.common_curve aCurve)
                 in ECC.scalarAdd aCurve n1 n2
                        == (n1 + n2) `mod` n
                        && ECC.scalarMul aCurve n1 n2
                            == (n1 * n2) `mod` n
            -- against the long way round, not against pointMul: what
            -- pointAddTwoMuls does with the two multiplications is the thing
            -- under test, so holding it to the same pointMul it calls would
            -- pin nothing.
            prop "double-scalar-mult" $ \aCurve (QAInteger n1) (QAInteger n2) -> do
                p1 <- arbitraryPoint aCurve
                p2 <- arbitraryPoint aCurve
                let pRes = ECC.pointAddTwoMuls aCurve n1 p1 n2 p2
                let pDef =
                        ECC.pointAdd
                            aCurve
                            (doubleAndAdd aCurve n1 p1)
                            (doubleAndAdd aCurve n2 p2)
                return $ pRes `propertyEq` pDef
