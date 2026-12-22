{-# LANGUAGE OverloadedStrings #-}

module NumberSpec (spec) where

import Imports

import Control.Exception (evaluate, try)
import Crypto.Number.Basic
import Crypto.Number.Generate
import Crypto.Number.ModArithmetic
import Crypto.Number.Prime
import qualified Crypto.Number.Serialize as BE
import qualified Crypto.Number.Serialize.LE as LE
import Data.Bits
import Data.ByteArray (Bytes)
import qualified Data.ByteArray as B

serializationVectors :: [(Int, Integer, ByteString)]
serializationVectors =
    [
        ( 128
        , 468189858948067662094510918729062682059955669513914188715630930503497261316361784677177564296207557978182700664806717692596876084916561811001371208806217360635705059859428069669992937334724312890015700331031248133952795914192719979937664050389500162437642525331653766885896869239678885404647468665996400635
        , "\x00\xaa\xae\x74\xc8\xec\x3c\x36\x06\x5e\x46\xca\x8e\x57\xab\x09\x87\xfd\xcd\x1f\xa4\xe7\xf9\xd2\x60\xd5\x4a\x1b\x74\xdc\xa8\x75\xd8\xdd\xff\x2b\x74\x28\x14\x59\x67\x6c\x82\xae\xa3\xa5\x1d\x3f\xb4\xb7\xfe\x5c\xd2\xf0\x7f\xd8\xd9\xa9\xb0\xce\x26\xc1\x26\x74\x96\xf5\xf6\x4c\x8f\x66\x7f\x5d\xf1\x68\x38\xd4\x03\x62\xe9\x30\xc8\xa1\xc1\x84\x97\x62\x20\xfd\xd7\x03\x35\xc1\x25\x45\x1b\x86\x81\x3d\xa4\x92\xc0\xd3\xdd\xfa\x86\x1d\xdf\x0a\xbb\xf4\xc0\x56\xf7\xa2\xb0\x3b\x52\xf7\xa5\x89\x4c\x69\x34\x91\x46\xd9\x57\xfb"
        )
    ,
        ( 128
        , 40031303476923779996794876613623495515025748694978019540894726181695410095832601107261950025830235596060960914255795497479135806963313279476038687192202016132891881954743054164975707083302554941058329647014950354509055121290280892911153779672733723699997592027662953953692834215577119173225643193201177329
        , "\x00\x0e\x97\xf9\xd5\x79\xb9\x90\x7c\x85\x48\x49\x01\x19\x64\xfb\x76\x31\xcd\x51\xfb\x8a\x9d\x55\xe5\xd3\x7b\x87\x2d\xad\x63\x2d\x6b\x1c\x84\x3f\x65\x95\xb6\xf3\x1a\xa9\x43\x3f\x06\x46\x7b\xf8\xf3\x35\x45\x84\x11\x56\x91\x53\x43\xd7\xe1\x6d\x80\x64\x14\x45\x35\x4e\x93\x7d\x5e\x48\xec\xe0\x79\x7b\x44\x8e\xab\x0f\xc4\x5f\xc6\xa1\x71\xee\x37\xb1\x55\x51\x98\x44\x57\xe3\xc3\x56\x3a\x50\x27\xaf\xa5\x1d\x1a\x0a\x90\x19\x0d\x14\xed\x3d\x93\x40\x62\x76\xa3\xaa\x00\x23\x86\xca\x98\xb2\x6e\x02\x43\xa7\xbc\xb1\xb2\xf1"
        )
    ,
        ( 128
        , 75152325976543603337003024341071663845101857195436434620947904288957274825323005869230041326941600298094896018190395352332646796347130114769768242670539699217743549573961461985255265474392937773768121046339453584830072421569334022498680626938734088755136253492360177084153487115846920446085149631919580041
        , "\x00\x1b\x65\xb1\x73\x74\xed\xd2\xcb\xb8\xf3\x6b\x3f\xc2\x05\xaa\x91\xab\x48\x5b\x03\x30\xae\x24\xa3\xec\x7a\x6a\xf0\x34\x73\x18\x04\xea\xe4\xd6\x19\x97\xc4\xc1\x13\x7d\x12\x0d\xd5\xcb\xbd\x18\x05\xc2\xce\x87\x66\x84\x12\xe8\x24\xa3\x31\x69\xfa\xf4\x2c\x21\x53\xa6\x04\x74\x78\xc4\x93\x0d\x38\x7f\x28\xfe\x80\x8e\xd2\x7b\x20\xc8\xf5\x1f\x0f\x73\x68\xb2\xe5\x08\xf1\x94\xa1\xe6\xcf\x3a\x2c\x12\x63\xda\x08\x3a\x78\x12\xb8\x11\x23\x3c\x38\x38\x10\x94\x2b\xac\x64\x5d\x67\x0c\xb6\x0d\xc3\x9a\x45\x39\x50\x8a\x63\x89"
        )
    ,
        ( 128
        , 132094272981815297755209818914225029878347650582749561568514551350741192910991391836297682842650690115955454061006435646226436379226218676796260483719213285072886626400953065229934239690821114513313427305727000011361769875430428291375851099221794646192854831002408178061474948738788927399080262963320752452
        , "\x00\x30\x27\xe0\xbf\x46\xec\x77\x2d\xc6\x06\x77\xbc\x68\x87\x3c\x1b\x2e\xc7\xb7\x6c\x88\x25\xec\x8c\x95\xbf\x74\xe5\x37\x01\x25\x96\xe1\x70\x33\x5c\x7d\xab\x1f\xc2\x9c\xad\xf7\xca\x26\x85\x2d\xfc\x8f\xc7\xab\x49\x28\xa4\x47\xe6\xd5\x6e\xfa\x0a\xbb\x57\xe4\xa2\x51\xc7\xc6\x12\x0f\xa9\x98\x69\xb8\x05\x84\xc5\xe3\x28\x86\x0f\x54\x1d\xf9\x92\x42\x9f\xb1\x77\x2b\x58\x89\xe2\xfc\x22\xb0\x1e\x71\x78\xea\x39\xc1\x87\x4f\xd4\x83\x2c\x96\x1d\xea\xd5\xf9\xf9\xb9\x7b\x86\xfa\xf6\xad\x5b\xb1\x3c\xe7\x11\xd7\x96\x89\x44"
        )
    ,
        ( 128
        , 577245873336454863811643140721674509319073059708446946821011267146688442860798353087462545395033001525475835015592425207995480357299993009193426638306801669333644226765032464458284920004140299209138389393494751627076239104390434285377314678827349631962212281858308570255468721491493027423799738158196939966
        , "\x00\xd2\x70\x41\xdb\x3d\xb5\xfe\x8c\xef\x79\xcf\x5b\x7b\x37\xb0\x05\xb8\x5a\x9b\x7d\x01\x28\xc7\xf5\x5a\x02\xba\xce\xbc\xf5\x8e\x91\x59\xd0\x42\x6f\x04\x82\x4b\x78\xb0\xdd\x91\x2e\x15\x9d\xea\x4f\x0c\x21\xc0\x67\x54\xa2\x39\xa8\xe1\x13\x8f\xa9\xff\x46\x2d\x11\x56\x04\xa0\xde\x64\xc8\x0f\xf4\x2c\xd2\x31\xdf\x2a\xfd\xac\xc7\x25\x58\xc8\xea\xfd\x47\x6e\xdd\x2a\x53\x02\x77\x49\xa7\x0d\x18\xfb\x05\x18\x4b\x28\xd3\xa2\x39\x8c\x83\x80\x90\xd1\xa8\x81\x56\x6f\xd1\x94\x9d\x65\x34\x95\x79\xc1\x27\xbc\x76\xc3\x5c\xbe"
        )
    ]

-- | Numbers built to fool a primality test: the Carmichael numbers, which
-- pass a Fermat test to every base coprime with them, and the strong
-- pseudoprimes to base 2.
carmichaels :: [Integer]
carmichaels =
    [ 561
    , 1105
    , 1729
    , 2465
    , 2821
    , 6601
    , 8911
    , 10585
    , 15841
    , 29341
    , 41041
    , 46657
    , 52633
    , 62745
    , 63973
    , 75361
    , 101101
    , 115921
    , 126217
    , 162401
    ]

strongPseudoprimesBase2 :: [Integer]
strongPseudoprimesBase2 =
    [ 2047
    , 3277
    , 4033
    , 4681
    , 8321
    , 15841
    , 29341
    , 42799
    , 49141
    , 52633
    , 65281
    , 74665
    , 80581
    , 85489
    , 88357
    , 90751
    ]

-- a 512-bit prime, and a 512-bit composite that is the product of two primes
bigPrime, bigComposite :: Integer
bigPrime = 2 ^ (512 :: Int) - 569
bigComposite = (2 ^ (256 :: Int) - 189) * (2 ^ (256 :: Int) - 357)

-- | The two sizes at which the exponentiation hands its multiplication to
-- s2n-bignum's assembly: a modulus of exactly sixteen or thirty-two 64-bit
-- limbs, which is 1024 or 2048 bits -- the halves a CRT exponentiation works
-- in for RSA-2048 and RSA-4096, and nothing else.  A property over moduli of
-- no particular size reaches that path only by accident, and the one below
-- with "a modulus a key would have" is 1025 bits, one limb too wide.
modulus1024, modulus2048 :: Integer
modulus1024 = bit 1023 .|. (bigPrime * bigComposite `mod` bit 1023) .|. 1
modulus2048 =
    bit 2047 .|. ((bigPrime * bigComposite) ^ (2 :: Int) `mod` bit 2047) .|. 1

-- | A number of up to this many bytes.  'QAInteger' stops at thirty-two,
-- which is too narrow for either of these: the base has to be able to fill a
-- modulus and to overflow it, and the exponent's length is what the window
-- walks.
wideOf :: Int -> Gen Integer
wideOf bytes = BE.os2ip <$> arbitraryBSof 0 bytes

-- the index is threaded through so that repeated calls cannot be shared
askAgain :: Int -> Integer -> Bool
askAgain i n = i `seq` primalityTestMillerRabin 1 n
{-# NOINLINE askAgain #-}

-- | Miller-Rabin draws witnesses from a generator this library builds itself,
-- so check the answers it reaches: against trial division over a range, over
-- the numbers built to fool such a test, and at a size a key would use.  The
-- last test is about the generator rather than the arithmetic: a pure function
-- has to give one answer, so the same number asked many times has to reach the
-- same verdict.
primalityTests :: Spec
primalityTests = describe "primality" $ do
    it "agrees with trial division on the odd numbers from 5 to 5001" $
        [n | n <- [5, 7 .. 5001], primalityTestMillerRabin 30 n /= primalityTestNaive n]
            `shouldBe` []
    it "calls the Carmichael numbers composite" $
        filter (primalityTestMillerRabin 30) carmichaels `shouldBe` []
    it "calls the strong pseudoprimes to base 2 composite" $
        filter (primalityTestMillerRabin 30) strongPseudoprimesBase2 `shouldBe` []
    it "sees through them from isProbablyPrime too" $
        filter isProbablyPrime (carmichaels ++ strongPseudoprimesBase2) `shouldBe` []
    it "calls a 512-bit prime prime and a 512-bit composite composite" $ do
        primalityTestMillerRabin 30 bigPrime `shouldBe` True
        primalityTestMillerRabin 30 bigComposite `shouldBe` False
    it "answers for the small numbers and the edges of the shortcut" $ do
        -- below two, nothing is prime, and the list of small primes answers up
        -- to its own end at 2903; past that the Miller-Rabin path takes over,
        -- and it has no answer for anything below four
        filter isProbablyPrime [-3, -1, 0, 1, 4, 6, 8, 9, 2911] `shouldBe` []
        filter (not . isProbablyPrime) [2, 3, 5, 7, 2897, 2903, 2909, 2917]
            `shouldBe` []
    it "reaches the same verdict every time it is asked" $
        map (`askAgain` 2465) [1 .. 20] `shouldBe` replicate 20 (askAgain 0 2465)

-- | The two exponentiations have to agree on every shape of argument: the
-- safe one is only meant to differ in how it spends its time.  The pairs are
-- (base, exponent, modulus), and cover a zero exponent, a zero base, a base
-- above the modulus, a negative base, a negative exponent (which GMP reads as
-- a request for the inverse), a modulus of one, and an even modulus, which
-- sends expSafe down the fast path.
exponentiationCorners :: [(Integer, Integer, Integer)]
exponentiationCorners =
    [ (2, 3, 1)
    , (0, 0, 7)
    , (0, 5, 7)
    , (1, 0, 7)
    , (9, 3, 7)
    , (-2, 3, 7)
    , (3, -1, 7)
    , (2, 3, 8)
    , (2, 0, 9)
    , (5, 1, 3)
    , (2, 256, 255)
    , (bigPrime, bigPrime - 2, bigComposite + 1)
    , (bigComposite, 65537, bigPrime)
    , (bigPrime + 1, 2 ^ (600 :: Int), bigPrime)
    , (3, 2 * bigPrime * bigComposite, 2 * bigPrime * bigComposite + 1)
    ]

exponentiationTests :: Spec
exponentiationTests = describe "exponentiation" $ do
    it "agrees with the fast one on the corners" $
        map safely exponentiationCorners `shouldBe` map fastly exponentiationCorners
    it "agrees with repetitive squaring on the corners" $
        [ (b, e, m)
        | (b, e, m) <- exponentiationCorners
        , e >= 0
        , m > 1
        , safely (b, e, m) /= naivePow (b `mod` m) e m
        ]
            `shouldBe` []
    prop "agrees with the fast one" $ \(QAInteger b) (QAInteger e) (QAInteger m') ->
        let m = abs m' + 1
         in expSafe b (abs e) m === expFast b (abs e) m
    prop "agrees with the fast one on a modulus a key would have" $
        \(QAInteger b) (QAInteger e) ->
            let m = 2 * bigPrime * bigComposite + 1 -- odd, and 1025 bits
             in expSafe b (abs e) m === expFast b (abs e) m
    prop "agrees with the fast one at the two sizes with assembly behind them" $
        forAll (elements [modulus1024, modulus2048]) $ \m ->
            forAll (wideOf 300) $ \b ->
                forAll (wideOf 256) $ \e ->
                    expSafe b e m === expFast b e m
    prop "agrees with the fast one whatever the exponent's length" $
        forAll (choose (0, 129)) $ \bytes ->
            forAll (wideOf bytes) $ \e ->
                forAll (wideOf 128) $ \b ->
                    expSafe b e modulus1024 === expFast b e modulus1024
    -- the C takes RSA's exponent at these sizes on some machines; plain
    -- squaring shares no multiplication with it
    prop "agrees with plain squaring on RSA's exponent at every key size" $
        forAll (elements [128, 192, 256, 384, 512]) $ \bytes ->
            forAll (wideOf bytes) $ \m' ->
                forAll (wideOf bytes) $ \b ->
                    let m = m' .|. bit (8 * bytes - 1) .|. 1
                     in expFast b 65537 m === naivePow (b `mod` m) 65537 m
    -- the fast one keeps R^2 for the last few moduli; asking under more of
    -- them than it keeps, round and round, would show one used for another
    it "keeps each modulus' constant to that modulus" $ do
        let ms = [modulus2048 - 2 * 0x10001 * fromIntegral k | k <- [0 .. 11 :: Int]]
            bs = [modulus2048 `div` (3 + fromIntegral k) | k <- [0 .. 11 :: Int]]
            asked = concat (replicate 3 (zip bs ms))
        [(b, m) | (b, m) <- asked, expFast b 65537 m /= expSafe b 65537 m] `shouldBe` []
  where
    safely (b, e, m) = expSafe b e m
    fastly (b, e, m) = expFast b e m
    -- an answer owing nothing to the library, for the corners to be held to
    naivePow b e m = foldl (\acc isSet -> acc * acc * (if isSet then b else 1) `mod` m) 1 bits
      where
        bits = [testBit e i | i <- [numBits e - 1, numBits e - 2 .. 0]]

-- | The safe inverse has to answer exactly what the ordinary one answers, on
-- a prime modulus, where it works out the inverse by Fermat, and on every
-- other one, where that answer is not an inverse and it has to notice and ask
-- the ordinary one instead.
inverseTests :: Spec
inverseTests = describe "inverse" $ do
    it "agrees with the plain inverse on the corners" $
        [ (g, m)
        | (g, m) <-
            [ (0, 1)
            , (0, 7)
            , (1, 7)
            , (3, 7)
            , (7, 7)
            , (8, 7)
            , (3, 9)
            , (6, 9)
            , (2, 8)
            , (4, 8)
            , (5, 8)
            , (-3, 7)
            , (bigPrime, bigComposite)
            , (bigComposite, bigPrime)
            ]
        , inverseSafe g m /= inverse g m
        ]
            `shouldBe` []
    prop "agrees with the plain inverse" $ \(QAInteger g) (QAInteger m') ->
        let m = abs m' + 1
         in inverseSafe g m === inverse g m
    prop "agrees with the plain inverse on a prime modulus" $ \(QAInteger g) ->
        inverseSafe g bigPrime === inverse g bigPrime
    prop "inverts" $ \(QAInteger g) ->
        let g' = g `mod` bigPrime
         in g'
                /= 0 ==> fmap (\i -> g' * i `mod` bigPrime) (inverseSafe g' bigPrime) === Just 1

spec :: Spec
spec = do
    primalityTests
    it "gcde with a zero" $ do
        gcde 5 0 `shouldBe` (1, 0, 5)
        gcde (-5) 0 `shouldBe` (-1, 0, 5)
        gcde 0 5 `shouldBe` (0, 1, 5)
        let (_, _, d) = gcde 0 0 in d `shouldBe` 0
    -- both used to return the buffer as it was allocated
    it "i2osp refuses a negative number" $ do
        evaluate (BE.i2osp (-5) :: Bytes) `shouldThrow` anyErrorCall
        evaluate (LE.i2osp (-5) :: Bytes) `shouldThrow` anyErrorCall
    exponentiationTests
    inverseTests
    prop "num-bits" $ \(Int1_2901 i) ->
        and
            [ (numBits (2 ^ i - 1) == i)
            , (numBits (2 ^ i) == i + 1)
            , (numBits (2 ^ i + (2 ^ i - 1)) == i + 1)
            ]
    prop "num-bits2" $ \(Positive i) ->
        not (i `testBit` numBits i) && (i `testBit` (numBits i - 1))
    -- how many bytes it takes to write the number, which is what every
    -- serialization here asks before it allocates.  Held to counting the
    -- divisions, so that it is not the same expression on both sides.
    prop "num-bytes" $ \(Positive i) ->
        numBytes i == byteCount i
    prop "num-bytes-small" $ \() ->
        map numBytes [0, 1, 255, 256, 257, 65535, 65536] == [0, 1, 1, 2, 2, 2, 3]
    -- the magnitude, which is what GMP counts, and what the fallback used to
    -- divide by 256 forever looking for a quotient of zero
    prop "num-bits-negative" $ \(Positive i) ->
        numBits (negate i) == numBits i
    prop "generate-param" $ \testDRG (Int1_2901 bits) ->
        let r = withTestDRG testDRG $ generateParams bits (Just SetHighest) False
         in r >= 0 && numBits r == bits && testBit r (bits - 1)
    prop "generate-param2" $ \testDRG (Int1_2901 m1bits) ->
        let bits = m1bits + 1 -- make sure minimum is 2
            r = withTestDRG testDRG $ generateParams bits (Just SetTwoHighest) False
         in r >= 0 && numBits r == bits && testBit r (bits - 1) && testBit r (bits - 2)
    -- one bit has no second highest; this used to write a byte past the buffer
    prop "generate-param2 with one bit" $ \testDRG ->
        withTestDRG testDRG (generateParams 1 (Just SetTwoHighest) False) == 1
    prop "generate-param-odd" $ \testDRG (Int1_2901 bits) ->
        let r = withTestDRG testDRG $ generateParams bits Nothing True
         in r >= 0 && odd r
    prop "generate-range" $ \testDRG (Positive range) ->
        let r = withTestDRG testDRG $ generateMax range
         in 0 <= r && r < range
    prop "generate-prime" $ \testDRG (Int0_2901 baseBits') ->
        let baseBits = baseBits' `mod` 800
            bits = 5 + baseBits -- generating lower than 5 bits causes an error ..
            prime = withTestDRG testDRG $ generatePrime bits
         in bits == numBits prime
    -- what generatePrime settles on has to answer to the test anyone else
    -- would put it to, whatever it did to convince itself
    prop "generate-prime-is-prime" $ \testDRG (Int0_2901 baseBits') ->
        let baseBits = baseBits' `mod` 800
            bits = 5 + baseBits
            prime = withTestDRG testDRG $ generatePrime bits
         in isProbablyPrime prime
    prop "generate-safe-prime-is-prime" $ \testDRG (Int0_2901 baseBits') ->
        let baseBits = baseBits' `mod` 200
            bits = 6 + baseBits
            prime = withTestDRG testDRG $ generateSafePrime bits
         in isProbablyPrime prime && isProbablyPrime ((prime - 1) `div` 2)
    prop "generate-safe-prime" $ \testDRG (Int0_2901 baseBits') ->
        let baseBits = baseBits' `mod` 200
            bits = 6 + baseBits
            prime = withTestDRG testDRG $ generateSafePrime bits
         in bits == numBits prime
    prop "as-power-of-2-and-odd" $ \n ->
        let (e, a1) = asPowerOf2AndOdd n
         in n == (2 ^ e) * a1
    prop "squareRoot" $ \testDRG (Int0_2901 baseBits') -> do
        let baseBits = baseBits' `mod` 500
            bits = 5 + baseBits -- generating lower than 5 bits causes an error ..
            p = withTestDRG testDRG $ generatePrime bits
        g <- choose (1, p - 1)
        let square x = (x * x) `mod` p
            r = square <$> squareRoot p g
        case jacobi g p of
            Just 1 -> return $ Just g `assertEq` r
            Just (-1) -> return $ Nothing `assertEq` r
            _ -> error "invalid jacobi result"
    -- 561, 1729 and 2465 are Carmichael numbers, on which this did not end
    it "squareRoot ends for a composite modulus" $ do
        let answer p g =
                either (\ModulusAssertionError -> Nothing) id
                    <$> try (evaluate (squareRoot p g))
            composites =
                [ p
                | p <- [9, 17 .. 1200] ++ [1729, 2465, 6601, 8911, 1024651 ^ (2 :: Int)]
                , not (isProbablyPrime p)
                ]
        wrong <-
            sequence
                [ (\r -> [(p, g) | Just y <- [r], (y * y - g) `mod` p /= 0]) <$> answer p g
                | p <- composites
                , g <- [1 .. 60]
                ]
        concat wrong `shouldBe` []
    prop "marshalling-be" $ \qaInt ->
        getQAInteger qaInt == BE.os2ip (BE.i2osp (getQAInteger qaInt) :: Bytes)
    prop "marshalling-le" $ \qaInt ->
        getQAInteger qaInt == LE.os2ip (LE.i2osp (getQAInteger qaInt) :: Bytes)
    prop "be-rev-le" $ \qaInt ->
        getQAInteger qaInt
            == LE.os2ip (B.reverse (BE.i2osp (getQAInteger qaInt) :: Bytes))
    prop "be-rev-le-40" $ \qaInt ->
        getQAInteger qaInt
            == LE.os2ip (B.reverse (BE.i2ospOf_ 40 (getQAInteger qaInt) :: Bytes))
    prop "le-rev-be" $ \qaInt ->
        getQAInteger qaInt
            == BE.os2ip (B.reverse (LE.i2osp (getQAInteger qaInt) :: Bytes))
    prop "le-rev-be-40" $ \qaInt ->
        getQAInteger qaInt
            == BE.os2ip (B.reverse (LE.i2ospOf_ 40 (getQAInteger qaInt) :: Bytes))
    describe "marshalling-kat-to-bytearray" $
        sequence_ $
            zipWith toSerializationKat [katZero ..] serializationVectors
    describe "marshalling-kat-to-integer" $
        sequence_ $
            zipWith toSerializationKatInteger [katZero ..] serializationVectors
  where
    toSerializationKat i (sz, n, ba) = it (show i) (BE.i2ospOf_ sz n `shouldBe` ba)
    toSerializationKatInteger i (_, n, ba) = it (show i) (BE.os2ip ba `shouldBe` n)

-- | How many bytes the number takes, by taking them off one at a time.
byteCount :: Integer -> Int
byteCount = length . takeWhile (> 0) . iterate (`div` 256)
