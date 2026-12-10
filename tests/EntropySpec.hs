-- | The system source of entropy.
--
-- There is nothing here to check the bytes against -- they are supposed to
-- be unpredictable, and a test that said otherwise would be a test of the
-- kernel.  What can be checked is that the right number of them comes back,
-- which is where an implementation of the call with a limit per request
-- goes wrong: @getentropy(3)@ refuses more than 256 bytes at a time, so a
-- backend that forgets to loop answers a short buffer for anything larger.
module EntropySpec (spec) where

import Control.Exception (try)
import qualified Data.ByteString as BS
import Data.Maybe (catMaybes)
import Foreign.Marshal.Alloc (allocaBytes)
import Test.Hspec
import Utils (needsInt64)

import Crypto.Random.Entropy (EntropyError (..), getEntropy)
import Crypto.Random.Entropy.Unsafe (
    gatherBackend,
    replenish,
    supportedBackends,
 )
import Crypto.Random.EntropyPool (createEntropyPoolWith, getEntropyFrom)

spec :: Spec
spec = describe "the system entropy source" $ do
    mapM_ lengthCase [0, 1, 31, 32, 255, 256, 257, 512, 1000]

    it "does not answer the same thing twice" $ do
        a <- getEntropy 64 :: IO BS.ByteString
        b <- getEntropy 64 :: IO BS.ByteString
        a `shouldNotBe` b

    it "is not answering a constant" $ do
        b <- getEntropy 1024 :: IO BS.ByteString
        BS.length (BS.filter (== BS.head b) b) `shouldSatisfy` (< 64)

    -- getEntropy would not notice: replenish tops a short answer up from
    -- the next backend, so the buffer comes back full either way and the
    -- system call is quietly replaced by the device file.  The backend has
    -- to be asked on its own.
    it "the best backend fills a buffer larger than one request on its own" $ do
        bs <- catMaybes `fmap` sequence supportedBackends
        case bs of
            [] -> expectationFailure "no source of entropy on this system"
            (b : _) -> do
                n <- allocaBytes 1000 $ \ptr -> gatherBackend b ptr 1000
                n `shouldBe` 1000

    -- A system with no source of entropy is the one failure this library
    -- cannot answer, and it used to be an `error`, which a caller could not
    -- tell from a bug.  There is no way to take the sources away from a
    -- running machine, but replenish can be handed the empty list, which is
    -- the same question.
    it "says so with an exception when there is no source at all" $ do
        r <- allocaBytes 16 $ \ptr -> try (replenish 16 [] ptr)
        r `shouldBe` Left NoEntropySource

    -- an empty buffer was allocated for these and then written into
    it "refuses a negative length" $ do
        (getEntropy (-1) :: IO BS.ByteString) `shouldThrow` anyErrorCall
        bs <- catMaybes `fmap` sequence supportedBackends
        pool <- createEntropyPoolWith 64 bs
        (getEntropyFrom pool (-1) :: IO BS.ByteString) `shouldThrow` anyErrorCall
    it "refuses a negative length that is 64 modulo 2^32" $ do
        needsInt64
        (getEntropy (negate (2 ^ (32 :: Int)) + 64) :: IO BS.ByteString)
            `shouldThrow` anyErrorCall

    -- getEntropyFrom on a pool of size zero used to loop forever
    it "refuses an entropy pool of size zero" $ do
        bs <- catMaybes `fmap` sequence supportedBackends
        createEntropyPoolWith 0 bs `shouldThrow` anyErrorCall

lengthCase :: Int -> Spec
lengthCase n =
    it ("gives back the " ++ show n ++ " bytes asked for") $ do
        b <- getEntropy n :: IO BS.ByteString
        BS.length b `shouldBe` n
