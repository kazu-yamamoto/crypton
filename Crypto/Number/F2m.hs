-- |
-- Module      : Crypto.Math.F2m
-- License     : BSD-style
-- Maintainer  : Danny Navarro <j@dannynavarro.net>
-- Stability   : experimental
-- Portability : Good
--
-- This module provides basic arithmetic operations over F₂m. Performance is
-- not optimal and it doesn't provide protection against timing
-- attacks. The @m@ parameter is implicitly derived from the irreducible
-- polynomial where applicable.
module Crypto.Number.F2m (
    BinaryPolynomial,
    addF2m,
    mulF2m,
    squareF2m',
    squareF2m,
    powF2m,
    modF2m,
    sqrtF2m,
    invF2m,
    divF2m,
    quadraticF2m,
) where

import Crypto.Internal.WordArray
import Crypto.Number.Basic
import Data.Bits (
    bit,
    setBit,
    shift,
    shiftL,
    shiftR,
    testBit,
    unsafeShiftR,
    xor,
    (.&.),
    (.|.),
 )
import qualified Data.List as L
import Data.Word (Word32)

-- | Binary Polynomial represented by an integer
type BinaryPolynomial = Integer

-- | Addition over F₂m. This is just a synonym of 'xor'.
addF2m
    :: Integer
    -> Integer
    -> Integer
addF2m = xor
{-# INLINE addF2m #-}

-- | Reduction by modulo over F₂m.
--
-- This function is undefined for negative arguments, because their bit
-- representation is platform-dependent. Zero modulus is also prohibited.
modF2m
    :: BinaryPolynomial
    -- ^ Modulus
    -> Integer
    -> Integer
modF2m fx i
    | fx < 0 || i < 0 =
        error "modF2m: negative number represent no binary polynomial"
    | fx == 0 = error "modF2m: cannot divide by zero polynomial"
    | fx == 1 = 0
    | otherwise = case tailExponents fx of
        Just es -> fold es i
        Nothing -> go i
  where
    lfx = log2 fx
    -- one bit at a time, for a modulus with too many terms to be worth the
    -- other way
    go n
        | s == 0 = n `addF2m` fx
        | s < 0 = n
        | otherwise = go $ n `addF2m` shift fx s
      where
        s = log2 n - lfx

    -- x^m is the rest of the modulus, so everything above bit m folds back in
    -- as a copy of the number's top shifted by each of the modulus's lower
    -- exponents: a handful of shifts, where the loop above takes one step per
    -- bit of excess
    mask = (1 `shiftL` lfx) - 1
    fold es n
        | n <= mask = n
        | otherwise =
            fold
                es
                (L.foldl' (\acc e -> acc `xor` (hi `shiftL` e)) (n .&. mask) es)
      where
        hi = n `shiftR` lfx
{-# INLINE modF2m #-}

-- | The exponents of a modulus below its leading term, when there are few
-- enough of them to reduce with.
--
-- Every binary curve in use has a trinomial or a pentanomial here, which is
-- three or five exponents; sixteen is the point past which folding stops being
-- the cheaper way.
tailExponents :: BinaryPolynomial -> Maybe [Int]
tailExponents fx = go (log2 fx - 1) 0 []
  where
    go i n acc
        | i < 0 = Just acc
        | n > 16 = Nothing
        | testBit fx i = go (i - 1) (n + 1 :: Int) (i : acc)
        | otherwise = go (i - 1) n acc

-- | Multiplication over F₂m.
--
-- This function is undefined for negative arguments, because their bit
-- representation is platform-dependent. Zero modulus is also prohibited.
mulF2m
    :: BinaryPolynomial
    -- ^ Modulus
    -> Integer
    -> Integer
    -> Integer
mulF2m fx n1 n2
    | fx < 0
        || n1 < 0
        || n2 < 0 =
        error "mulF2m: negative number represent no binary polynomial"
    | fx == 0 = error "mulF2m: cannot multiply modulo zero polynomial"
    | otherwise = modF2m fx (go n2 0 0)
  where
    -- Four bits of the multiplier at a time, against the sixteen multiples of
    -- n1 that four bits can ask for.  A bit at a time is four times the
    -- shifting and exclusive-oring, and each of those allocates.
    go 0 _ acc = acc
    go v sh acc =
        go (v `shiftR` 4) (sh + 4) (acc `xor` (multiple (v .&. 0xf) `shiftL` sh))

    m2 = n1 `shiftL` 1
    m4 = n1 `shiftL` 2
    m8 = n1 `shiftL` 3
    m3 = m2 `xor` n1
    m5 = m4 `xor` n1
    m6 = m4 `xor` m2
    m7 = m6 `xor` n1
    m9 = m8 `xor` n1
    m10 = m8 `xor` m2
    m11 = m10 `xor` n1
    m12 = m8 `xor` m4
    m13 = m12 `xor` n1
    m14 = m12 `xor` m2
    m15 = m14 `xor` n1

    multiple 1 = n1
    multiple 2 = m2
    multiple 3 = m3
    multiple 4 = m4
    multiple 5 = m5
    multiple 6 = m6
    multiple 7 = m7
    multiple 8 = m8
    multiple 9 = m9
    multiple 10 = m10
    multiple 11 = m11
    multiple 12 = m12
    multiple 13 = m13
    multiple 14 = m14
    multiple 15 = m15
    multiple _ = 0
{-# INLINEABLE mulF2m #-}

-- | Squaring over F₂m.
--
-- This function is undefined for negative arguments, because their bit
-- representation is platform-dependent. Zero modulus is also prohibited.
squareF2m
    :: BinaryPolynomial
    -- ^ Modulus
    -> Integer
    -> Integer
squareF2m fx = modF2m fx . squareF2m'
{-# INLINE squareF2m #-}

-- | Squaring over F₂m without reduction by modulo.
--
-- The implementation utilizes the fact that for binary polynomial S(x) we have
-- S(x)^2 = S(x^2). In other words, insert a zero bit between every bits of argument: 1101 -> 1010001.
--
-- This function is undefined for negative arguments, because their bit
-- representation is platform-dependent.
squareF2m'
    :: Integer
    -> Integer
squareF2m' n
    | n < 0 = error "mulF2m: negative number represent no binary polynomial"
    | otherwise = go n 0 0
  where
    -- A byte at a time, through a table of the sixteen-bit patterns a byte
    -- spreads into.  A bit at a time is eight times the work, and setting a
    -- bit of an Integer allocates another one.
    go 0 _ acc = acc
    go v sh acc =
        go
            (v `shiftR` 8)
            (sh + 16)
            ( acc
                .|. (fromIntegral (arrayRead32 spreadTable (fromIntegral (v .&. 0xff))) `shiftL` sh)
            )

-- | Each byte, with a zero inserted between every pair of its bits.
spreadTable :: Array32
spreadTable = array32 256 [spread b | b <- [0 .. 255]]
  where
    spread :: Int -> Word32
    spread b =
        L.foldl' (\acc i -> if testBit b i then setBit acc (2 * i) else acc) 0 [0 .. 7]
{-# NOINLINE spreadTable #-}

{-# INLINE squareF2m' #-}

-- | Exponentiation in F₂m by computing @a^b mod fx@.
--
-- This implements an exponentiation by squaring based solution. It inherits the
-- same restrictions as 'squareF2m'. Negative exponents are disallowed.
powF2m
    :: BinaryPolynomial
    -- ^ Modulus
    -> Integer
    -- ^ a
    -> Integer
    -- ^ b
    -> Integer
powF2m fx a b
    | b < 0 = error "powF2m: negative exponents disallowed"
    | b == 0 = if fx > 1 then 1 else 0
    | even b = squareF2m fx x
    | otherwise = mulF2m fx a (squareF2m' x)
  where
    x = powF2m fx a (b `div` 2)

-- | Square rooot in F₂m.
--
-- We exploit the fact that @a^(2^m) = a@, or in particular, @a^(2^m - 1) = 1@
-- from a classical result by Lagrange. Thus the square root is simply @a^(2^(m
-- - 1))@.
sqrtF2m
    :: BinaryPolynomial
    -- ^ Modulus
    -> Integer
    -- ^ a
    -> Integer
sqrtF2m fx a
    | fx < 2 = error "sqrtF2m: the modulus must have a degree of one at least"
    | otherwise = go (log2 fx - 1) a
  where
    go 0 x = x
    go n x = go (n - 1) (squareF2m fx x)

-- | Extended GCD algorithm for polynomials. For @a@ and @b@ returns @(g, u, v)@ such that @a * u + b * v == g@.
--
-- Reference: https://en.wikipedia.org/wiki/Polynomial_greatest_common_divisor#B.C3.A9zout.27s_identity_and_extended_GCD_algorithm
gcdF2m
    :: Integer
    -> Integer
    -> (Integer, Integer, Integer)
gcdF2m a b = go (a, b, 1, 0, 0, 1)
  where
    go (g, 0, u, _, v, _) =
        (g, u, v)
    go (r0, r1, s0, s1, t0, t1) =
        go
            ( r1
            , r0 `addF2m` shift r1 j
            , s1
            , s0 `addF2m` shift s1 j
            , t1
            , t0 `addF2m` shift t1 j
            )
      where
        j = max 0 (log2 r0 - log2 r1)

-- | Modular inversion over F₂m.
-- If @n@ doesn't have an inverse, 'Nothing' is returned.
--
-- This function is undefined for negative arguments, because their bit
-- representation is platform-dependent. Zero modulus is also prohibited.
invF2m
    :: BinaryPolynomial
    -- ^ Modulus
    -> Integer
    -> Maybe Integer
invF2m fx n = if g == 1 then Just (modF2m fx u) else Nothing
  where
    (g, u, _) = gcdF2m n fx
{-# INLINEABLE invF2m #-}

-- | Division over F₂m. If the dividend doesn't have an inverse it returns
-- 'Nothing'.
--
-- This function is undefined for negative arguments, because their bit
-- representation is platform-dependent. Zero modulus is also prohibited.
divF2m
    :: BinaryPolynomial
    -- ^ Modulus
    -> Integer
    -- ^ Dividend
    -> Integer
    -- ^ Divisor
    -> Maybe Integer
    -- ^ Quotient
divF2m fx n1 n2 = mulF2m fx n1 <$> invF2m fx n2
{-# INLINE divF2m #-}

traceF2m :: BinaryPolynomial -> Integer -> Integer
traceF2m fx = foldr addF2m 0 . take (log2 fx) . iterate (squareF2m fx)
{-# INLINE traceF2m #-}

halfTraceF2m :: BinaryPolynomial -> Integer -> Integer
halfTraceF2m fx =
    foldr addF2m 0
        . take (1 + log2 fx `unsafeShiftR` 1)
        . iterate (squareF2m fx . squareF2m fx)
{-# INLINE halfTraceF2m #-}

-- | Solve a quadratic equation of the form @x^2 + x = a@ in F₂m.
quadraticF2m :: BinaryPolynomial -> Integer -> Maybe Integer
quadraticF2m fx a
    | traceF2m fx a /= 0 = Nothing
    | odd m = Just $ halfTraceF2m fx a
    -- the half trace answers for an odd degree only; for an even one, with t
    -- any element of trace one, IEEE 1363 A.4.7
    | otherwise = solve <$> L.find ((== 1) . traceF2m fx) [bit i | i <- [0 .. m - 1]]
  where
    m = log2 fx
    solve t = fst $ L.foldl' (\(z, w) _ -> step t z w) (0, a) [2 .. m]
    step t z w =
        let w2 = squareF2m fx w
         in (squareF2m fx z `addF2m` mulF2m fx w2 t, w2 `addF2m` a)
{-# INLINEABLE quadraticF2m #-}
