{-# LANGUAGE DataKinds #-}
{-# LANGUAGE OverloadedStrings #-}

module Hash.CSHAKESpec (spec) where

import Crypto.Hash (SHAKE128 (..), SHAKE256 (..), hashWith)
import qualified Crypto.Hash.CSHAKE as C
import qualified Data.ByteArray as BA
import Data.ByteArray.Encoding (Base (Base16), convertFromBase)
import qualified Data.ByteString as B

import Imports

unhex :: ByteString -> ByteString
unhex = either error id . convertFromBase Base16

bytesOf :: BA.ByteArrayAccess ba => ba -> ByteString
bytesOf = BA.convert

emailSignature :: ByteString
emailSignature = "Email Signature"

short, long :: ByteString
short = B.pack [0x00 .. 0x03]
long = B.pack [0x00 .. 0xc7]

-- | NIST cSHAKE samples 1 to 4. All use N = "" and S = "Email Signature".
-- <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/cSHAKE_samples.pdf>
kats :: Spec
kats = do
    it "NIST cSHAKE128 sample 1" $
        cshake128 short
            `shouldBe` unhex
                "c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5"
    it "NIST cSHAKE128 sample 2" $
        cshake128 long
            `shouldBe` unhex
                "c5221d50e4f822d96a2e8881a961420f294b7b24fe3d2094baed2c6524cc166b"
    it "NIST cSHAKE256 sample 3" $
        cshake256 short
            `shouldBe` unhex
                "d008828e2b80ac9d2218ffee1d070c48b8e4c87bff32c9699d5b6896eee0edd1\
                \64020e2be0560858d9c00c037e34a96937c561a74c412bb4c746469527281c8c"
    it "NIST cSHAKE256 sample 4" $
        cshake256 long
            `shouldBe` unhex
                "07dc27b11e51fbac75bc7b3c1d983e8b4b85fb1defaf218912ac864302730917\
                \27f42b17ed1df63e8ec118f04b23633c1dfb1574c8fb55cb45da8e25afb092bb"
  where
    cshake128 msg =
        bytesOf (C.cshake B.empty emailSignature msg :: C.CSHAKE (SHAKE128 256))
    cshake256 msg =
        bytesOf (C.cshake B.empty emailSignature msg :: C.CSHAKE (SHAKE256 512))

-- | Name or customization string, empty about half the time.
arbitraryString :: Gen ByteString
arbitraryString = oneof [pure B.empty, arbitraryBSof 1 200]

-- | A function name, a customization string, and a message.
data Input = Input ByteString ByteString ByteString
    deriving (Show)

instance Arbitrary Input where
    arbitrary =
        Input <$> arbitraryString <*> arbitraryString <*> arbitraryBSof 0 2901

properties :: Spec
properties = do
    describe "empty N and S is SHAKE" $ do
        prop "SHAKE128" $ isSHAKE (SHAKE128 :: SHAKE128 256)
        prop "SHAKE256" $ isSHAKE (SHAKE256 :: SHAKE256 512)

    describe "incremental matches one-shot" $ do
        prop "SHAKE128" $ incremental (SHAKE128 :: SHAKE128 256)
        prop "SHAKE256" $ incremental (SHAKE256 :: SHAKE256 512)

    describe "shorter output is a prefix of longer output" $ do
        prop "SHAKE128" $ \(Input n s msg) ->
            let short' = C.cshake n s msg :: C.CSHAKE (SHAKE128 256)
                long' = C.cshake n s msg :: C.CSHAKE (SHAKE128 512)
             in bytesOf short' `propertyEq` B.take 32 (bytesOf long')
        prop "SHAKE256" $ \(Input n s msg) ->
            let short' = C.cshake n s msg :: C.CSHAKE (SHAKE256 256)
                long' = C.cshake n s msg :: C.CSHAKE (SHAKE256 512)
             in bytesOf short' `propertyEq` B.take 32 (bytesOf long')

    describe "bit lengths not a multiple of 8 truncate" $ do
        prop "SHAKE128" $ \(Input n s msg) ->
            let odd' = C.cshake n s msg :: C.CSHAKE (SHAKE128 252)
                full = C.cshake n s msg :: C.CSHAKE (SHAKE128 256)
             in bytesOf odd' `propertyEq` truncateBits 252 (bytesOf full)
        prop "SHAKE256" $ \(Input n s msg) ->
            let odd' = C.cshake n s msg :: C.CSHAKE (SHAKE256 508)
                full = C.cshake n s msg :: C.CSHAKE (SHAKE256 512)
             in bytesOf odd' `propertyEq` truncateBits 508 (bytesOf full)
  where
    isSHAKE :: C.HashSHAKE a => a -> ArbitraryBS0_2901 -> Bool
    isSHAKE alg (ArbitraryBS0_2901 msg) =
        bytesOf (cshakeWith alg B.empty B.empty msg)
            `propertyEq` bytesOf (hashWith alg msg)

    incremental :: C.HashSHAKE a => a -> ChunkingLen -> Input -> Bool
    incremental alg ckLen (Input n s msg) =
        let ctx = C.updates (C.initialize n s) (chunkS ckLen msg)
         in cshakeWith alg n s msg `propertyEq` C.finalize ctx

    cshakeWith
        :: C.HashSHAKE a
        => a -> ByteString -> ByteString -> ByteString -> C.CSHAKE a
    cshakeWith _ = C.cshake

spec :: Spec
spec = do
    describe "KATs" kats
    describe "properties" properties
