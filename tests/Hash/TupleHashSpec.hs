{-# LANGUAGE DataKinds #-}
{-# LANGUAGE OverloadedStrings #-}

module Hash.TupleHashSpec (spec) where

import Crypto.Hash (SHAKE128 (..), SHAKE256 (..))
import qualified Crypto.Hash.TupleHash as T
import qualified Data.ByteArray as BA
import Data.ByteArray.Encoding (Base (Base16), convertFromBase)
import qualified Data.ByteString as B

import Imports

unhex :: ByteString -> ByteString
unhex = either error id . convertFromBase Base16

bytesOf :: BA.ByteArrayAccess ba => ba -> ByteString
bytesOf = BA.convert

myTupleApp :: ByteString
myTupleApp = "My Tuple App"

two, three :: [ByteString]
two = [B.pack [0x00 .. 0x02], B.pack [0x10 .. 0x15]]
three = two ++ [B.pack [0x20 .. 0x28]]

-- | NIST TupleHash samples 1 to 6.
-- <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/TupleHash_samples.pdf>
kats :: Spec
kats = do
    it "NIST TupleHash128 sample 1" $
        th128 B.empty two
            `shouldBe` unhex
                "c5d8786c1afb9b82111ab34b65b2c0048fa64e6d48e263264ce1707d3ffc8ed1"
    it "NIST TupleHash128 sample 2" $
        th128 myTupleApp two
            `shouldBe` unhex
                "75cdb20ff4db1154e841d758e24160c54bae86eb8c13e7f5f40eb35588e96dfb"
    it "NIST TupleHash128 sample 3" $
        th128 myTupleApp three
            `shouldBe` unhex
                "e60f202c89a2631eda8d4c588ca5fd07f39e5151998deccf973adb3804bb6e84"
    it "NIST TupleHash256 sample 4" $
        th256 B.empty two
            `shouldBe` unhex
                "cfb7058caca5e668f81a12a20a2195ce97a925f1dba3e7449a56f82201ec6073\
                \11ac2696b1ab5ea2352df1423bde7bd4bb78c9aed1a853c78672f9eb23bbe194"
    it "NIST TupleHash256 sample 5" $
        th256 myTupleApp two
            `shouldBe` unhex
                "147c2191d5ed7efd98dbd96d7ab5a11692576f5fe2a5065f3e33de6bba9f3aa1\
                \c4e9a068a289c61c95aab30aee1e410b0b607de3620e24a4e3bf9852a1d4367e"
    it "NIST TupleHash256 sample 6" $
        th256 myTupleApp three
            `shouldBe` unhex
                "45000be63f9b6bfd89f54717670f69a9bc763591a4f05c50d68891a744bcc6e7\
                \d6d5b5e82c018da999ed35b0bb49c9678e526abd8e85c13ed254021db9e790ce"
  where
    th128 s xs = bytesOf (T.tupleHash s xs :: T.TupleHash (SHAKE128 256))
    th256 s xs = bytesOf (T.tupleHash s xs :: T.TupleHash (SHAKE256 512))

-- | Customization string, empty about half the time.
arbitraryCustom :: Gen ByteString
arbitraryCustom = oneof [pure B.empty, arbitraryBSof 1 64]

-- | Tuple of up to 8 elements, each possibly empty.
arbitraryTuple :: Gen [ByteString]
arbitraryTuple = choose (0, 8) >>= \n -> replicateM n (arbitraryBSof 0 200)

-- | Splits a list into consecutive, possibly empty groups.
arbitraryGroups :: [a] -> Gen [[a]]
arbitraryGroups [] = oneof [pure [], pure [[]]]
arbitraryGroups xs = do
    n <- choose (0, length xs)
    let (g, rest) = splitAt n xs
    (g :) <$> arbitraryGroups rest

-- | A customization string and a tuple.
data Input = Input ByteString [ByteString]
    deriving (Show)

instance Arbitrary Input where
    arbitrary = Input <$> arbitraryCustom <*> arbitraryTuple

-- | A customization string and a tuple split into groups of elements.
data Grouped = Grouped ByteString [[ByteString]]
    deriving (Show)

instance Arbitrary Grouped where
    arbitrary =
        Grouped <$> arbitraryCustom <*> (arbitraryTuple >>= arbitraryGroups)

-- | A tuple with one element split in two non-empty parts.
data Split = Split ByteString [ByteString] ByteString ByteString [ByteString]
    deriving (Show)

instance Arbitrary Split where
    arbitrary =
        Split
            <$> arbitraryCustom
            <*> arbitraryTuple
            <*> arbitraryBSof 1 100
            <*> arbitraryBSof 1 100
            <*> arbitraryTuple

-- | A tuple cut in two at a point where an empty element can go.
data Cut = Cut ByteString [ByteString] [ByteString]
    deriving (Show)

instance Arbitrary Cut where
    arbitrary = do
        s <- arbitraryCustom
        xs <- arbitraryTuple
        k <- choose (0, length xs)
        let (pre, post) = splitAt k xs
        return $ Cut s pre post

properties :: Spec
properties = do
    describe "incremental matches one-shot" $ do
        prop "SHAKE128" $ incremental (SHAKE128 :: SHAKE128 256)
        prop "SHAKE256" $ incremental (SHAKE256 :: SHAKE256 512)

    describe "element boundaries change the output" $ do
        prop "SHAKE128" $ boundaries (SHAKE128 :: SHAKE128 256)
        prop "SHAKE256" $ boundaries (SHAKE256 :: SHAKE256 512)

    describe "empty elements change the output" $ do
        prop "SHAKE128" $ emptyElements (SHAKE128 :: SHAKE128 256)
        prop "SHAKE256" $ emptyElements (SHAKE256 :: SHAKE256 512)

    describe "output length is bound into the hash" $ do
        prop "SHAKE128" $ \(Input s xs) ->
            let short = T.tupleHash s xs :: T.TupleHash (SHAKE128 256)
                long = T.tupleHash s xs :: T.TupleHash (SHAKE128 512)
             in bytesOf short /= B.take 32 (bytesOf long)
        prop "SHAKE256" $ \(Input s xs) ->
            let short = T.tupleHash s xs :: T.TupleHash (SHAKE256 256)
                long = T.tupleHash s xs :: T.TupleHash (SHAKE256 512)
             in bytesOf short /= B.take 32 (bytesOf long)
        prop "SHAKE128 252 bits" $ \(Input s xs) ->
            let odd' = T.tupleHash s xs :: T.TupleHash (SHAKE128 252)
                full = T.tupleHash s xs :: T.TupleHash (SHAKE128 256)
             in bytesOf odd' /= truncateBits 252 (bytesOf full)
  where
    incremental :: T.HashSHAKE a => a -> Grouped -> Bool
    incremental alg (Grouped s groups) =
        let xs = concat groups
            oneShot = tupleHashWith alg s xs
            ctx = T.initialize s
            byElement = T.finalize (foldl' T.update ctx xs)
            byGroup = T.finalize (foldl' T.updates ctx groups)
         in oneShot `propertyEq` byElement
                && oneShot `propertyEq` byGroup

    boundaries :: T.HashSHAKE a => a -> Split -> Bool
    boundaries alg (Split s pre a b post) =
        tupleHashWith alg s (pre ++ [a <> b] ++ post)
            /= T.tupleHash s (pre ++ [a, b] ++ post)

    emptyElements :: T.HashSHAKE a => a -> Cut -> Bool
    emptyElements alg (Cut s pre post) =
        tupleHashWith alg s (pre ++ post)
            /= T.tupleHash s (pre ++ [B.empty] ++ post)

    tupleHashWith
        :: T.HashSHAKE a => a -> ByteString -> [ByteString] -> T.TupleHash a
    tupleHashWith _ = T.tupleHash

spec :: Spec
spec = do
    describe "KATs" kats
    describe "properties" properties
