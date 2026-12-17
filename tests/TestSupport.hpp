#pragma once

#ifdef WIN32
#include <winsock2.h>
#include <windows.h>
#endif //  WIN32

#include <cmath>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <new>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>
#include <rocksdb/env.h>
#include <rocksdb/file_system.h>
#include <boost/archive/binary_oarchive.hpp>
#include <boost/archive/binary_iarchive.hpp>
#include <boost/serialization/serialization.hpp>
#include <boost/test/unit_test.hpp>
#include "BaseUtils.h"
#include "AES_CTR_EncryptionProvider.h"
#include "PersistentQueue.h"

/**
 * @file TestSupport.hpp
 * @brief Boost.Test suite for the project: AES block/stream cipher, queue
 *        serialization, persistent FIFO queue and encryption header
 *        validation.
 *
 * Test groups are enabled with the feature macros at the top of the file
 * (`BLOCK_ENCRYPT_DECRYPT_TESTS`, `STREAM_ENCRYPT_DECRYPT_TESTS`, ...). The
 * helpers below build the shared test data and the encryption-header images;
 * every test case then reuses them.
 */

/**
 * @brief Implementation details of the unit tests (not part of the API).
 */
namespace
{
/// @brief Tolerance used to compare floating-point test data.
constexpr double Epsylon = 0.000000001;

/**
 * @brief Test element stored in the persistent queue.
 *
 * Mirrors `PersistenceQueueMessage` but is defined locally to keep the tests
 * independent from the demo application.
 */
struct TestData
{
    /// @brief Text field used to check string round-trips.
    std::string field1_{};

    /// @brief Second text field used to check string round-trips.
    std::string field2_{};

    /// @brief Unsigned field used to check integral round-trips.
    std::size_t field3_{};

    /// @brief Floating-point field compared with `Epsylon` tolerance.
    double field4_{};

    /// @brief 16-bit signed field used to check narrow integral round-trips.
    std::int16_t field5_{};

    /**
     * @brief Serializes/deserializes the test element.
     *
     * @tparam Archive Boost archive type.
     * @param[in,out] aArchive Archive to write to or read from.
     *
     * @note The second parameter is the Boost archive version; it is unused.
     */
    template<class Archive>
        void serialize(Archive& aArchive, const unsigned int /* aVersion */) {
        aArchive & field1_;
        aArchive & field2_;
        aArchive & field3_;
        aArchive & field4_;
        aArchive & field5_;
    }
};

/**
 * @brief Serializer of `TestData` for `PersistentQueue`.
 *
 * Produces a Boost binary archive padded to the requested alignment.
 */
class Serializer
{
public:
    /**
     * @brief Serializes a `TestData` value into an aligned buffer.
     *
     * @param[in]     aValue     Value to serialize.
     * @param[in]     aAlignment Alignment in bytes applied to the payload.
     * @param[in,out] aBufferSize On input: capacity limit; on output: actual
     *                           payload size.
     *
     * @return Owning pointer to the serialized bytes, or an empty pointer if
     *         the payload does not fit into @p aBufferSize.
     */
    std::unique_ptr<char[]> operator()(const TestData& aValue,
                                       const std::size_t aAlignment,
                                       std::size_t& aBufferSize)
    {
        std::unique_ptr<char[]> sResultBuffer;
        std::stringstream sStream;
        boost::archive::binary_oarchive sOut(sStream);
        sOut << aValue;
        utils::alignStream(sStream, aAlignment);
        const std::size_t sMaxSize = sStream.str().size();
        if (sMaxSize > aBufferSize) {
            return sResultBuffer;
        }
        sResultBuffer = std::make_unique<char[]>(sMaxSize);
        char* sPtr = sResultBuffer.get();
        std::memcpy(sPtr, sStream.str().data(), sMaxSize);
        aBufferSize = sMaxSize;
        return sResultBuffer;
    }
};

/**
 * @brief Deserializer of `TestData` for `PersistentQueue`.
 *
 * Restores a value from a Boost binary archive.
 */
class Deserializer
{
public:
    /**
     * @brief Deserializes a `TestData` value from a binary buffer.
     *
     * @param[in]  aRawData     Serialized bytes.
     * @param[in]  aRawDataSize Number of bytes in @p aRawData.
     * @param[in]  aAlignment   Expected payload alignment; the size must be a
     *                          multiple of it.
     * @param[out] aValue       Value to restore.
     *
     * @return `true` on success, `false` if the size is not aligned.
     */
    bool operator()(const void* aRawData,
                    const std::size_t aRawDataSize,
                    const std::size_t aAlignment,
                    TestData& aValue)
    {
        if (aRawDataSize % aAlignment != 0) {
            return false;
        }
        std::stringstream sInputStream(std::string(reinterpret_cast<const char*>(aRawData), aRawDataSize));
        boost::archive::binary_iarchive sIn(sInputStream);
        sIn >> aValue;
        return true;
    }
};

/// @brief Cyclic serialization/queue test data set (including empty values).
const TestData TestArray[] = {
    { .field1_ = "",         .field2_ = "",                  .field3_ = 0,       .field4_ = 0.0,      .field5_ =  0 },
    { .field1_ = "012345",   .field2_ = "A-B-C-D-E-F",       .field3_ = 1002003, .field4_ = -123.456, .field5_ = -1 },
    { .field1_ = "1234567",  .field2_ = "A-B-C-D",           .field3_ = 2003004, .field4_ = +234.567, .field5_ =  1 },
    { .field1_ = "2345",     .field2_ = "E-F-G-H-I-J-K",     .field3_ = 3004005, .field4_ = -345.678, .field5_ = -2 },
    { .field1_ = "67890",    .field2_ = "L-M-N-D-E-F-G-H-I", .field3_ = 4005006, .field4_ = +123.456, .field5_ =  3 },
    { .field1_ = "56789012", .field2_ = "E-F-G-H",           .field3_ = 5006007, .field4_ = -234.567, .field5_ =  0 },
    { .field1_ = "6789",     .field2_ = "F-G-H-I-J-K",       .field3_ = 6007008, .field4_ = +345.678, .field5_ = -3 },
    { .field1_ = "7897",     .field2_ = "G-E-H-I",           .field3_ = 7008009, .field4_ = -123.456, .field5_ =  3 },
    { .field1_ = "8901234",  .field2_ = "H-F-I-J-K-L-M",     .field3_ = 8009000, .field4_ = +234.567, .field5_ =  0 },
    { .field1_ = "56789",    .field2_ = "I-G-H-I-J-K",       .field3_ = 8000001, .field4_ = -0.67338, .field5_ = -3 }
};

/// @brief Database path for AES-128 (16-byte key) queue tests.
constexpr char TestFile_128[] = "fifo_queue.16.128.db";

/// @brief Database path for AES-192 (24-byte key) queue tests.
constexpr char TestFile_192[] = "fifo_queue.24.192.db";

/// @brief Database path for AES-256 (32-byte key) queue tests.
constexpr char TestFile_256[] = "fifo_queue.32.256.db";

/// @brief Database path for queue atomicity/reopen tests.
constexpr char TestFile_Atomicity[] = "fifo_queue.atomicity.db";

/// @brief Database path for queue factory tests.
constexpr char TestFile_Create[] = "fifo_queue.create.db";

/// @brief Database path for encrypted reopen/header invariant tests.
constexpr char TestFile_Recycle[] = "fifo_queue.recycle.db";

/// @brief Database path for queue compression tests.
constexpr char TestFile_Compression[] = "fifo_queue.compression.db";

/// @brief 16-byte AES-128 test key.
const std::string Key128 = "0123456789ABCDEF";

/// @brief 24-byte AES-192 test key.
const std::string Key192 = "0123456789ABCDEFfedcba98";

/// @brief 32-byte AES-256 test key.
const std::string Key256 = "0123456789ABCDEFfedcba9876543210";

/// @brief 16-byte (128-bit) test IV / CTR counter block.
const std::string IV128 = "qwertyasdfghzxcv";

/**
 * @brief Decodes a hexadecimal string into a byte string.
 *
 * @param[in] aHex Hexadecimal representation (even number of characters).
 *
 * @return Decoded bytes.
 */
[[maybe_unused]] std::string FromHex(const std::string& aHex)
{
    BOOST_REQUIRE_EQUAL(aHex.size() % 2, 0);

    const auto sNibble = [](const char aChar) -> unsigned int {
        if (aChar >= '0' && aChar <= '9') {
            return static_cast<unsigned int>(aChar - '0');
        }
        if (aChar >= 'a' && aChar <= 'f') {
            return static_cast<unsigned int>(aChar - 'a' + 10);
        }
        if (aChar >= 'A' && aChar <= 'F') {
            return static_cast<unsigned int>(aChar - 'A' + 10);
        }
        BOOST_FAIL("Invalid hexadecimal character [" << aChar << "]");
        return 0;
    };

    std::string sResult;
    sResult.reserve(aHex.size() / 2);

    for (std::size_t sIdx = 0; sIdx < aHex.size(); sIdx += 2) {
        const unsigned int sHigh = sNibble(aHex[sIdx]);
        const unsigned int sLow = sNibble(aHex[sIdx + 1]);
        sResult.push_back(static_cast<char>((sHigh << 4) | sLow));
    }

    return sResult;
}

#ifdef BLOCK_ENCRYPT_DECRYPT_TESTS
/**
 * @brief Encrypts and decrypts `aDataSize` bytes in single-block mode.
 *
 * Verifies that block-by-block encryption with `AESBlockCipher` produces
 * ciphertext different from the plaintext and that decryption restores it.
 *
 * @param[in] aDataSize Number of bytes to process (must be a multiple of the
 *                      AES block size).
 * @param[in] aKey      AES key (16/24/32 bytes).
 * @param[in] aIV       16-byte IV.
 */
void doBlockEncryptDecryptTest(const std::size_t aDataSize,
                               const std::string& aKey,
                               const std::string& aIV)
{
    BOOST_REQUIRE(ROCKSDB_NAMESPACE::AESBlob::ValidateLength(aKey.size(),
                                                            ROCKSDB_NAMESPACE::AESBlob::BlobUsage::Key) == true);
    BOOST_REQUIRE(ROCKSDB_NAMESPACE::AESBlob::ValidateLength(aIV.size(),
                                                            ROCKSDB_NAMESPACE::AESBlob::BlobUsage::IV) == true);

    ROCKSDB_NAMESPACE::AESBlob sKey;
    ROCKSDB_NAMESPACE::AESBlob sIV;

    sKey.setLength(aKey.size());
    std::copy(aKey.cbegin(), aKey.cend(), sKey.getBlobToUpdate().begin());

    sIV.setLength(aIV.size());
    std::copy(aIV.cbegin(), aIV.cend(), sIV.getBlobToUpdate().begin());

    //
    // Create and populate test plain data buffer
    std::vector<char> sPlainData(aDataSize, 0);

    for (std::size_t sIdx = 0; sIdx < aDataSize; sIdx++) {
        sPlainData[sIdx] = static_cast<char>('A' + (sIdx % 26));
    }

    //
    // Create a copy of plain data to be compared
    std::vector<char> sEncryptedData = sPlainData;
    std::vector<char> sDecryptedData(aDataSize);

    //
    // Create a Cipher instance
    auto sCipher = std::make_shared<ROCKSDB_NAMESPACE::AESBlockCipherSptr_t::element_type>(sKey, sIV);

    BOOST_REQUIRE(aDataSize % sCipher->BlockSize() == 0);

    //
    // Encrypt plain data "in place" in block mode
    char* sPtr = nullptr;
    for (sPtr = sEncryptedData.data();
         sPtr < sEncryptedData.data() + sEncryptedData.size();
         sPtr += sCipher->BlockSize()) {
        auto sStatus = sCipher->Encrypt(sPtr);
        BOOST_REQUIRE(sStatus.ok());
    }

    BOOST_REQUIRE(sPtr == sEncryptedData.data() + sEncryptedData.size());

    //
    // Prepare the data block for decryption
    std::copy(sEncryptedData.begin(), sEncryptedData.end(), sDecryptedData.begin());

    //
    // Decrypt the data "in place" in block mode
    for (sPtr =  sDecryptedData.data();
         sPtr < sDecryptedData.data() + sDecryptedData.size();
         sPtr += sCipher->BlockSize()) {
        auto sStatus = sCipher->Decrypt(sPtr);
        BOOST_REQUIRE(sStatus.ok());
    }

    //
    // Compare plain, encrypted and decrypted data
    BOOST_REQUIRE(std::memcmp(sEncryptedData.data(), sPlainData.data(), aDataSize) != 0);
    BOOST_REQUIRE(std::memcmp(sPlainData.data(), sDecryptedData.data(), aDataSize) == 0);
}
#endif //  BLOCK_ENCRYPT_DECRYPT_TESTS

#ifdef STREAM_ENCRYPT_DECRYPT_TESTS
/**
 * @brief Encrypts and decrypts a buffer at an offset with `AES_CTR_CipherStream`.
 *
 * Besides the basic round-trip, decrypts the ciphertext a second time in
 * overlapping windows with increasing stream offsets, verifying that random
 * access produces the same plaintext as a single pass.
 *
 * @param[in] aStreamName Stream name (diagnostics).
 * @param[in] aOffset     Initial file offset of the buffer.
 * @param[in] aDataSize   Number of bytes to process.
 * @param[in] aKey        AES key (16/24/32 bytes).
 * @param[in] aIV         16-byte IV.
 */
void doStreamEncryptDecryptTest([[maybe_unused]] const std::string& aStreamName,
                                const std::uint64_t aOffset,
                                const std::size_t aDataSize,
                                const std::string& aKey,
                                const std::string& aIV)
{
    BOOST_REQUIRE(ROCKSDB_NAMESPACE::AESBlob::ValidateLength(aKey.size(),
                                                            ROCKSDB_NAMESPACE::AESBlob::BlobUsage::Key) == true);
    BOOST_REQUIRE(ROCKSDB_NAMESPACE::AESBlob::ValidateLength(aIV.size(),
                                                            ROCKSDB_NAMESPACE::AESBlob::BlobUsage::IV) == true);

    //
    // Create and populate test plain data buffer
    std::vector<char> sPlainData(aDataSize, 0);

    for (std::size_t sIdx = 0; sIdx < aDataSize; sIdx++) {
        sPlainData[sIdx] = static_cast<char>('A' + (sIdx % 26));
    }

    //
    // Create a copy of plain data to be compared
    std::vector<char> sEncryptedData = sPlainData;
    std::vector<char> sDecryptedData(aDataSize);

    //
    // Create a Cipher Stream
    auto sCipherStream = std::make_unique<ROCKSDB_NAMESPACE::AES_CTR_CipherStreamSptr_t::element_type>(aKey, aIV);

    //
    // Encrypt plain data
    auto sStatus = sCipherStream->Encrypt(aOffset, sEncryptedData.data(), sEncryptedData.size());
    BOOST_REQUIRE(sStatus.ok());

    //
    // Prepare the data block for decryption
    std::copy(sEncryptedData.begin(), sEncryptedData.end(), sDecryptedData.begin());

    //
    // Decrypt the data
    sStatus = sCipherStream->Decrypt(aOffset, sDecryptedData.data(), sDecryptedData.size());
    BOOST_REQUIRE(sStatus.ok());

    //
    // Compare plain, encrypted and decrypted data
    BOOST_REQUIRE(std::memcmp(sEncryptedData.data(), sPlainData.data(), aDataSize) != 0);
    BOOST_REQUIRE(std::memcmp(sPlainData.data(), sDecryptedData.data(), aDataSize) == 0);

    //
    // Try to decrypt the stream by using of incremented offset
    std::size_t sOffset = 0;
    std::size_t sOffsetIncrement = 10;
    while (sEncryptedData.size() > sOffset) {
        std::copy(sEncryptedData.begin(), sEncryptedData.end(), sDecryptedData.begin());
        sStatus = sCipherStream->Decrypt(aOffset + sOffset,
                                         sDecryptedData.data() + sOffset,
                                         sDecryptedData.size() - sOffset);
        BOOST_REQUIRE(sStatus.ok());
        BOOST_REQUIRE(std::memcmp(sPlainData.data() + sOffset,
                                  sDecryptedData.data() + sOffset,
                                  aDataSize - sOffset) == 0);
        sOffset += sOffsetIncrement;
    }
}

/**
 * @brief Checks a NIST SP 800-38A AES-CTR known-answer vector.
 *
 * Encrypts the plaintext in one pass, compares the result with the expected
 * ciphertext, decrypts it back and checks that a single block encrypted at an
 * unaligned-to-stream offset matches the corresponding ciphertext slice.
 *
 * @param[in] aKeyHex        AES key (16/24/32 bytes) in hexadecimal.
 * @param[in] aIVHex         Initial counter block (16 bytes) in hexadecimal.
 * @param[in] aPlainHex      Plaintext blocks in hexadecimal.
 * @param[in] aCipherHex     Expected ciphertext blocks in hexadecimal.
 */
void doAESCTRKnownAnswerTest(const std::string& aKeyHex,
                             const std::string& aIVHex,
                             const std::string& aPlainHex,
                             const std::string& aCipherHex)
{
    const std::string sKey = FromHex(aKeyHex);
    const std::string sIV = FromHex(aIVHex);
    const std::string sPlain = FromHex(aPlainHex);
    const std::string sExpectedCipher = FromHex(aCipherHex);

    BOOST_REQUIRE_EQUAL(sPlain.size(), sExpectedCipher.size());
    BOOST_REQUIRE_EQUAL(sIV.size(), ROCKSDB_NAMESPACE::AESBlob::AESMaxIVLength);

    ROCKSDB_NAMESPACE::AESBlob sKeyBlob(sKey);
    ROCKSDB_NAMESPACE::AESBlob sIVBlob(sIV);

    auto sCipherStream = std::make_unique<ROCKSDB_NAMESPACE::AES_CTR_CipherStream>(sKeyBlob,
                                                                                   sIVBlob);

    std::vector<char> sData(sPlain.begin(), sPlain.end());

    auto sStatus = sCipherStream->Encrypt(0, sData.data(), sData.size());
    BOOST_REQUIRE(sStatus.ok());
    BOOST_REQUIRE(std::memcmp(sData.data(),
                              sExpectedCipher.data(),
                              sExpectedCipher.size()) == 0);

    //
    // Decrypt back to the original plaintext
    sStatus = sCipherStream->Decrypt(0, sData.data(), sData.size());
    BOOST_REQUIRE(sStatus.ok());
    BOOST_REQUIRE(std::memcmp(sData.data(), sPlain.data(), sPlain.size()) == 0);

    //
    // Random access: a single block encrypted at its file offset must match
    // the corresponding block of the full pass (counter = IV + offset / 16)
    constexpr std::size_t sBlockSize = 16;
    BOOST_REQUIRE(sPlain.size() >= 3 * sBlockSize);

    std::vector<char> sBlock(sPlain.begin() + sBlockSize,
                             sPlain.begin() + 2 * sBlockSize);
    sStatus = sCipherStream->Encrypt(sBlockSize, sBlock.data(), sBlock.size());
    BOOST_REQUIRE(sStatus.ok());
    BOOST_REQUIRE(std::memcmp(sBlock.data(),
                              sExpectedCipher.data() + sBlockSize,
                              sBlockSize) == 0);
}

/**
 * @brief Checks an encrypt/decrypt round-trip for one offset/size pair.
 *
 * Verifies that encrypting in one call and in two adjacent chunks produces the
 * same ciphertext, and that decrypting restores the plaintext. This exercises
 * partial blocks at the beginning and at the end of the buffer.
 *
 * @param[in] aKey       AES key (16/24/32 bytes).
 * @param[in] aIV        16-byte IV.
 * @param[in] aOffset    File offset of the buffer.
 * @param[in] aDataSize  Number of bytes in the buffer.
 */
void doStreamRoundTripCheck(const std::string& aKey,
                            const std::string& aIV,
                            const std::uint64_t aOffset,
                            const std::size_t aDataSize)
{
    std::vector<char> sPlain(aDataSize);

    for (std::size_t sIdx = 0; sIdx < aDataSize; sIdx++) {
        sPlain[sIdx] = static_cast<char>('A' + ((sIdx * 31 + aOffset) % 26));
    }

    auto sCipherStream = std::make_unique<ROCKSDB_NAMESPACE::AES_CTR_CipherStream>(aKey,
                                                                                   aIV);

    std::vector<char> sEncrypted = sPlain;
    BOOST_REQUIRE(sCipherStream->Encrypt(aOffset,
                                         sEncrypted.data(),
                                         sEncrypted.size()).ok());
    if (aDataSize > 1) {
        BOOST_REQUIRE(std::memcmp(sEncrypted.data(), sPlain.data(), aDataSize) != 0);
    }

    //
    // Splitting the buffer into two adjacent calls must not change the output
    if (aDataSize > 1) {
        std::vector<char> sSplit = sPlain;
        const std::size_t sFirstPart = aDataSize / 2;

        BOOST_REQUIRE(sCipherStream->Encrypt(aOffset,
                                             sSplit.data(),
                                             sFirstPart).ok());
        BOOST_REQUIRE(sCipherStream->Encrypt(aOffset + sFirstPart,
                                             sSplit.data() + sFirstPart,
                                             aDataSize - sFirstPart).ok());
        BOOST_REQUIRE(sSplit == sEncrypted);
    }

    BOOST_REQUIRE(sCipherStream->Decrypt(aOffset,
                                         sEncrypted.data(),
                                         sEncrypted.size()).ok());
    BOOST_REQUIRE(sEncrypted == sPlain);
}
#endif //  STREAM_ENCRYPT_DECRYPT_TESTS

#ifdef SIMPLE_SERIALIZE_DESERIALIZE_TESTS
/**
 * @brief Checks a single serialize/deserialize round-trip.
 *
 * @tparam SerializerClass   Serializer type under test.
 * @tparam DeserializerClass Deserializer type under test.
 * @param[in] aAlignment Alignment passed to both serializer and deserializer.
 */
template <typename SerializerClass, typename DeserializerClass> void doSimpleSerializeDeserializeTest(const std::size_t aAlignment)
{
    using Serializer_t = SerializerClass;
    using Deserializer_t = DeserializerClass;

    Serializer_t sSerializer;
    Deserializer_t sDeserializer;

    std::size_t sBufferSize = PersistentQueueLimits::RocksDBMaxRawDataSize;

    const TestData sTestDataOriginal = {
        .field1_ = "0123456789qwertyuiop[]asdfghjkl;",
        .field2_ = "zxcvbskjd3jopr32jop23rui932rhnk3rf2oiuyh32r",
        .field3_ = 11223344,
        .field4_ = 0.111222,
        .field5_ = -1356
    };
    TestData sTestDataResulting;

    std::unique_ptr<char[]> sResultBuffer = sSerializer(sTestDataOriginal,
                                                        aAlignment,
                                                        sBufferSize);
    BOOST_REQUIRE(sResultBuffer.get() != nullptr);
    BOOST_REQUIRE((sBufferSize % aAlignment) == 0);

    bool sRes = sDeserializer(sResultBuffer.get(),
                              sBufferSize,
                              aAlignment,
                              sTestDataResulting);

    BOOST_REQUIRE(sRes == true);
    BOOST_REQUIRE(sTestDataResulting.field1_ == sTestDataOriginal.field1_);
    BOOST_REQUIRE(sTestDataResulting.field2_ == sTestDataOriginal.field2_);
    BOOST_REQUIRE(sTestDataResulting.field3_ == sTestDataOriginal.field3_);
    BOOST_REQUIRE(std::abs(sTestDataResulting.field4_ - sTestDataOriginal.field4_) <= Epsylon);
    BOOST_REQUIRE(sTestDataResulting.field5_ == sTestDataOriginal.field5_);
}
#endif // SIMPLE_SERIALIZE_DESERIALIZE_TESTS

#ifdef SIMPLE_SERIALIZE_DESERIALIZE_TESTS
/**
 * @brief Checks serialize/deserialize round-trips for every element of
 *        `TestArray`.
 *
 * @tparam SerializerClass   Serializer type under test.
 * @tparam DeserializerClass Deserializer type under test.
 * @param[in] aAlignment Alignment passed to both serializer and deserializer.
 */
template <typename SerializerClass, typename DeserializerClass> void doCyclicSimpleSerializeDeserializeTest(const std::size_t aAlignment)
{
    using Serializer_t = SerializerClass;
    using Deserializer_t = DeserializerClass;

    Serializer_t sSerializer;
    Deserializer_t sDeserializer;
    std::size_t sBufferSize = 0;

    for (const auto& sTestDataOriginal: TestArray) {
        TestData sTestDataResulting;
        sBufferSize = PersistentQueueLimits::RocksDBMaxRawDataSize;
        std::unique_ptr<char[]> sResultBuffer = sSerializer(sTestDataOriginal,
                                                            aAlignment,
                                                            sBufferSize);
        BOOST_REQUIRE(sResultBuffer.get() != nullptr);
        BOOST_REQUIRE((sBufferSize % aAlignment) == 0);

        bool sRes = sDeserializer(sResultBuffer.get(),
                                  sBufferSize,
                                  aAlignment,
                                  sTestDataResulting);

        BOOST_REQUIRE(sRes == true);
        BOOST_REQUIRE(sTestDataResulting.field1_ == sTestDataOriginal.field1_);
        BOOST_REQUIRE(sTestDataResulting.field2_ == sTestDataOriginal.field2_);
        BOOST_REQUIRE(sTestDataResulting.field3_ == sTestDataOriginal.field3_);
        BOOST_REQUIRE(std::abs(sTestDataResulting.field4_ - sTestDataOriginal.field4_) <= Epsylon);
        BOOST_REQUIRE(sTestDataResulting.field5_ == sTestDataOriginal.field5_);
    }
}
#endif //  SIMPLE_SERIALIZE_DESERIALIZE_TESTS

/**
 * @brief Opens a test queue through `PersistentQueue::create()`.
 *
 * @tparam Queue_t Queue type to create.
 * @param[in] aDBFile  Database path.
 * @param[in] aKey     Master key or an empty blob.
 * @param[in] aOptions Queue options.
 *
 * @return The opened queue; fails the test if creation failed.
 */
template <typename Queue_t>
Queue_t OpenTestQueue(const std::filesystem::path& aDBFile,
                      const ROCKSDB_NAMESPACE::AESBlob& aKey,
                      const PersistentQueueOptions& aOptions = {})
{
    auto sResult = Queue_t::create(aDBFile, aKey, aOptions);
    BOOST_REQUIRE_MESSAGE(sResult.has_value(),
                          "Queue creation failed: [" << (sResult ? std::string() : sResult.error()) << "]");
    return std::move(*sResult);
}

#ifdef SIMPLE_PERSISTENT_QUEUE_TESTS
/**
 * @brief Single enqueue/get/pop cycle of an unencrypted `PersistentQueue`.
 *
 * @tparam SerializerClass   Serializer type.
 * @tparam DeserializerClass Deserializer type.
 * @tparam MaxRawDataSize    Maximum serialized element size.
 * @tparam BlockSize         Queue data alignment.
 * @param[in] aDBFile Database path (removed by the caller).
 */
template <typename SerializerClass,
          typename DeserializerClass,
          std::size_t MaxRawDataSize = PersistentQueueLimits::RocksDBMaxRawDataSize,
          std::size_t BlockSize = 1>
void doSimplePersistentQueueTest(const std::filesystem::path aDBFile)
{
    using Serializer_t = SerializerClass;
    using Deserializer_t = DeserializerClass;
    constexpr std::size_t Alignment = BlockSize;
    ROCKSDB_NAMESPACE::AESBlob sEmptyKey;
    sEmptyKey.reset();

    using TestPersistentQueue_t = PersistentQueue<TestData, Serializer_t, Deserializer_t, MaxRawDataSize, Alignment>;

    const TestData sTestDataOriginal = {
        .field1_ = "0123456789qwertyuiop[]asdfghjkl;",
        .field2_ = "zxcvbskjd3jopr32jop23rui932rhnk3rf2oiuyh32r",
        .field3_ = 11223344,
        .field4_ = 0.111222,
        .field5_ = -1356
    };
    TestData sTestDataResulting;

    TestPersistentQueue_t sTestQueue = OpenTestQueue<TestPersistentQueue_t>(aDBFile, sEmptyKey);

    BOOST_REQUIRE(sTestQueue.get(sTestDataResulting) == false);
    BOOST_REQUIRE(sTestQueue.pop() == true);
    BOOST_REQUIRE(sTestQueue.empty() == true);

    BOOST_REQUIRE(sTestQueue.enqueue(sTestDataOriginal) == true);
    BOOST_REQUIRE(sTestQueue.empty() == false);
    BOOST_REQUIRE(sTestQueue.get(sTestDataResulting) == true);
    BOOST_REQUIRE(sTestQueue.empty() == false);
    BOOST_REQUIRE(sTestQueue.pop() == true);
    BOOST_REQUIRE(sTestQueue.empty() == true);

    BOOST_REQUIRE(sTestDataResulting.field1_ == sTestDataOriginal.field1_);
    BOOST_REQUIRE(sTestDataResulting.field2_ == sTestDataOriginal.field2_);
    BOOST_REQUIRE(sTestDataResulting.field3_ == sTestDataOriginal.field3_);
    BOOST_REQUIRE(std::abs(sTestDataResulting.field4_ - sTestDataOriginal.field4_) <= Epsylon);
    BOOST_REQUIRE(sTestDataResulting.field5_ == sTestDataOriginal.field5_);
}
#endif //  SIMPLE_PERSISTENT_QUEUE_TESTS

#ifdef CYCLIC_SIMPLE_PERSISTENT_QUEUE_TESTS
/**
 * @brief Enqueues and then drains `TestArray` several times, checking FIFO
 *        order and value integrity.
 *
 * @tparam SerializerClass   Serializer type.
 * @tparam DeserializerClass Deserializer type.
 * @tparam MaxRawDataSize    Maximum serialized element size.
 * @tparam BlockSize         Queue data alignment.
 * @param[in] aDBFile Database path (removed by the caller).
 */
template <typename SerializerClass,
          typename DeserializerClass,
          std::size_t MaxRawDataSize = PersistentQueueLimits::RocksDBMaxRawDataSize,
          std::size_t BlockSize = 1>
void doCyclicSimplePersistentQueueTest(const std::filesystem::path aDBFile)
{
    using Serializer_t = SerializerClass;
    using Deserializer_t = DeserializerClass;

    constexpr std::size_t Alignment = BlockSize;
    constexpr std::size_t MaxLoops = 100;

    using TestPersistentQueue_t = PersistentQueue<TestData, Serializer_t, Deserializer_t, MaxRawDataSize, Alignment>;

    ROCKSDB_NAMESPACE::AESBlob sEmptyKey;
    sEmptyKey.reset();

    TestData sTestDataResulting;
    TestPersistentQueue_t sTestQueue = OpenTestQueue<TestPersistentQueue_t>(aDBFile, sEmptyKey);

    BOOST_REQUIRE(sTestQueue.empty() == true);
    BOOST_REQUIRE(sTestQueue.get(sTestDataResulting) == false);
    BOOST_REQUIRE(sTestQueue.pop() == true);

    for (std::size_t sIdx = 0; sIdx < MaxLoops; sIdx++) {
        for (const auto& sTestDataOriginal: TestArray) {
            BOOST_REQUIRE(sTestQueue.enqueue(sTestDataOriginal) == true);
            BOOST_REQUIRE(sTestQueue.empty() == false);
        }
    }

    for (std::size_t sIdx = 0; sIdx < MaxLoops; sIdx++) {
        for (const auto& sTestDataOriginal: TestArray) {
            BOOST_REQUIRE(sTestQueue.empty() == false);
            BOOST_REQUIRE(sTestQueue.get(sTestDataResulting) == true);
            BOOST_REQUIRE(sTestQueue.pop() == true);

            BOOST_REQUIRE(sTestDataResulting.field1_ == sTestDataOriginal.field1_);
            BOOST_REQUIRE(sTestDataResulting.field2_ == sTestDataOriginal.field2_);
            BOOST_REQUIRE(sTestDataResulting.field3_ == sTestDataOriginal.field3_);
            BOOST_REQUIRE(std::abs(sTestDataResulting.field4_ - sTestDataOriginal.field4_) <= Epsylon);
            BOOST_REQUIRE(sTestDataResulting.field5_ == sTestDataOriginal.field5_);
        }
    }
}
#endif //  CYCLIC_SIMPLE_PERSISTENT_QUEUE_TESTS

#if defined(CYCLIC_REOPEN_PERSISTENT_QUEUE_TESTS) || defined(CYCLIC_REOPEN_ENCRYPTED_PERSISTENT_QUEUE_TESTS)
/**
 * @brief Fills a queue, closes and reopens the database, then drains it.
 *
 * Verifies that the FIFO state survives a process restart (counters are
 * persisted) and that data decrypts correctly when @p aKey is not empty.
 *
 * @tparam SerializerClass   Serializer type.
 * @tparam DeserializerClass Deserializer type.
 * @tparam MaxRawDataSize    Maximum serialized element size.
 * @tparam BlockSize         Queue data alignment.
 * @param[in] aKey      Master key; an empty blob disables encryption.
 * @param[in] aDBFile   Database path (recreated by the helper).
 * @param[in] aMaxLoops Number of `TestArray` passes to enqueue.
 */
template <typename SerializerClass,
          typename DeserializerClass,
          std::size_t MaxRawDataSize = PersistentQueueLimits::RocksDBMaxRawDataSize,
          std::size_t BlockSize = 1>
void doCyclicReopenPersistentQueueTest(const ROCKSDB_NAMESPACE::AESBlob& aKey,
                                       const std::filesystem::path& aDBFile,
                                       const std::size_t aMaxLoops)
{
    using Serializer_t = SerializerClass;
    using Deserializer_t = DeserializerClass;

    constexpr std::size_t Alignment = BlockSize;

    using TestPersistentQueue_t = PersistentQueue<TestData, Serializer_t, Deserializer_t, MaxRawDataSize, Alignment>;

    std::error_code sErrorCode;
    std::filesystem::remove_all(aDBFile, sErrorCode);

    //
    // Note: RocksDB database is created just first keys are written into;
    //       in other words files may be missing that cannot be considered as
    //       an issue
    ///// BOOST_REQUIRE(std::filesystem::exists(aDBFile, sErrorCode) == false);

    {
        TestData sTestDataResulting;
        TestPersistentQueue_t sTestQueue = OpenTestQueue<TestPersistentQueue_t>(aDBFile, aKey);

        BOOST_REQUIRE(std::filesystem::exists(aDBFile, sErrorCode) == true);

        BOOST_REQUIRE(sTestQueue.empty() == true);
        BOOST_REQUIRE(sTestQueue.get(sTestDataResulting) == false);
        BOOST_REQUIRE(sTestQueue.pop() == true);

        for (std::size_t sIdx = 0; sIdx < aMaxLoops; sIdx++) {
            for (const auto& sTestDataOriginal: TestArray) {
                BOOST_REQUIRE(sTestQueue.enqueue(sTestDataOriginal) == true);
                BOOST_REQUIRE(sTestQueue.empty() == false);
            }
        }
    }

    BOOST_REQUIRE(std::filesystem::exists(aDBFile, sErrorCode) == true);

    {
        TestData sTestDataResulting;
        TestPersistentQueue_t sTestQueue = OpenTestQueue<TestPersistentQueue_t>(aDBFile, aKey);

        BOOST_REQUIRE(sTestQueue.empty() == false);

        for (std::size_t sIdx = 0; sIdx < aMaxLoops; sIdx++) {
            for (const auto& sTestDataOriginal: TestArray) {
                BOOST_REQUIRE(sTestQueue.empty() == false);
                BOOST_REQUIRE(sTestQueue.get(sTestDataResulting) == true);
                BOOST_REQUIRE(sTestQueue.pop() == true);

                BOOST_REQUIRE(sTestDataResulting.field1_ == sTestDataOriginal.field1_);
                BOOST_REQUIRE(sTestDataResulting.field2_ == sTestDataOriginal.field2_);
                BOOST_REQUIRE(sTestDataResulting.field3_ == sTestDataOriginal.field3_);
                BOOST_REQUIRE(std::abs(sTestDataResulting.field4_ - sTestDataOriginal.field4_) <= Epsylon);
                BOOST_REQUIRE(sTestDataResulting.field5_ == sTestDataOriginal.field5_);
            }
        }

        BOOST_REQUIRE(sTestQueue.empty() == true);
        BOOST_REQUIRE(sTestQueue.get(sTestDataResulting) == false);
        BOOST_REQUIRE(sTestQueue.pop() == true);
    }
}
#endif //  CYCLIC_REOPEN_PERSISTENT_QUEUE_TESTS || CYCLIC_REOPEN_ENCRYPTED_PERSISTENT_QUEUE_TESTS

#ifdef ENCRYPTION_HEADER_VALIDATION_TESTS
//
// Note: the values below mirror the on-disk encryption header layout
//       (format version 2, see AES_CTR_EncryptionProvider):
//         * magic            - "Encrypted" (9 bytes)
//         * version          - 1 byte (2)
//         * flags            - 1 byte (bit 0: header is authenticated)
//         * master key id    - 4 bytes (big-endian)
//         * wrap IV length   - 1 byte
//         * wrap IV          - 16 bytes
//         * key length       - 1 byte
//         * file key         - 16/24/32 bytes (wrapped)
//         * IV length        - 1 byte
//         * file IV          - 16 bytes
//         * zero padding up to 992 bytes
//         * HMAC-SHA256      - 32 bytes
//

/// @brief Total encryption header (file prefix) size in bytes.
constexpr std::size_t HeaderSize = 4096;

/// @brief Length of the header magic string (`"Encrypted"`).
constexpr std::size_t HeaderMagicLength = 9;

/// @brief Supported header format version.
constexpr unsigned char HeaderVersion = 2;

/// @brief Offset of the format version field.
constexpr std::size_t HeaderVersionOffset = HeaderMagicLength;

/// @brief Offset of the flags field.
constexpr std::size_t HeaderFlagsOffset = HeaderVersionOffset + 1;

/// @brief Offset of the master key id field.
constexpr std::size_t HeaderKeyIdOffset = HeaderFlagsOffset + 1;

/// @brief Offset of the key-wrap IV length field.
constexpr std::size_t HeaderWrapIVLengthOffset = HeaderKeyIdOffset + 4;

/// @brief Offset of the key-wrap IV.
constexpr std::size_t HeaderWrapIVOffset = HeaderWrapIVLengthOffset + 1;

/// @brief Offset of the one-byte file key length field.
constexpr std::size_t HeaderKeyLengthOffset = HeaderWrapIVOffset + 16;

/// @brief Offset of the file key (assuming a 16-byte key).
constexpr std::size_t HeaderKeyOffset = HeaderKeyLengthOffset + 1;

/// @brief Offset of the one-byte IV length field (16-byte key).
constexpr std::size_t HeaderIVLengthOffset128 = HeaderKeyOffset + 16;

/// @brief Offset of the file IV (16-byte key).
constexpr std::size_t HeaderIVOffset128 = HeaderIVLengthOffset128 + 1;

/// @brief Offset of the header HMAC-SHA256.
constexpr std::size_t HeaderHmacOffset = HeaderSize - 32;

/// @brief File name used when creating/parsing test headers.
constexpr char HeaderTestFileName[] = "header_test_file";

/**
 * @brief Builds a valid encryption header for the given master key.
 *
 * @param[in] aKey Master key string (16/24/32 bytes).
 *
 * @return `HeaderSize` bytes: magic, version, flags, key id, wrap IV, wrapped
 *         key, IV, zero padding and HMAC.
 */
std::vector<char> MakeValidEncryptionHeader(const std::string& aKey = Key128)
{
    auto sProviderResult = ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
        ROCKSDB_NAMESPACE::AESBlob(aKey));
    BOOST_REQUIRE(sProviderResult.has_value());
    const auto& sProvider = *sProviderResult;
    std::vector<char> sHeader(HeaderSize, 0);

    auto sStatus = sProvider->CreateNewPrefix(HeaderTestFileName,
                                             sHeader.data(),
                                             sHeader.size());
    BOOST_REQUIRE(sStatus.ok());

    return sHeader;
}

/**
 * @brief Tries to create a cipher stream from a (possibly malformed) header.
 *
 * @param[in] aHeader Header bytes.
 * @param[in] aSize   Number of bytes to expose as the prefix (allows
 *                    simulating truncated headers).
 * @param[in] aKey    Master key string.
 *
 * @return Status returned by `CreateCipherStream`.
 */
ROCKSDB_NAMESPACE::Status TryCreateCipherStream(const std::vector<char>& aHeader,
                                                const std::size_t aSize,
                                                const std::string& aKey = Key128)
{
    auto sProviderResult = ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
        ROCKSDB_NAMESPACE::AESBlob(aKey));
    BOOST_REQUIRE(sProviderResult.has_value());
    const auto& sProvider = *sProviderResult;
    ROCKSDB_NAMESPACE::Slice sPrefix(aHeader.data(), aSize);
    ROCKSDB_NAMESPACE::BlockAccessCipherStreamPtr_t sStream;

    return sProvider->CreateCipherStream(HeaderTestFileName,
                                        ROCKSDB_NAMESPACE::EnvOptions(),
                                        sPrefix,
                                        &sStream);
}
#endif //  ENCRYPTION_HEADER_VALIDATION_TESTS

/**
 * @brief Suite fixture which removes the queue test databases.
 *
 * Runs before and after the suite, so tests always start with clean RocksDB
 * directories.
 */
class TestSuiteFixture_PersistentQueue
{
public:

    /**
     * @brief Removes the test databases before the suite runs.
     */
    inline TestSuiteFixture_PersistentQueue()
    {
        std::error_code sErrorCode;
        std::filesystem::remove_all(TestFile_128, sErrorCode);
        std::filesystem::remove_all(TestFile_192, sErrorCode);
        std::filesystem::remove_all(TestFile_256, sErrorCode);
        std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);
        std::filesystem::remove_all(TestFile_Create, sErrorCode);
        std::filesystem::remove_all(TestFile_Recycle, sErrorCode);
        std::filesystem::remove_all(TestFile_Compression, sErrorCode);
    }

    /**
     * @brief Removes the test databases after the suite finishes.
     */
    inline ~TestSuiteFixture_PersistentQueue()
    {
        std::error_code sErrorCode;
        std::filesystem::remove_all(TestFile_128, sErrorCode);
        std::filesystem::remove_all(TestFile_192, sErrorCode);
        std::filesystem::remove_all(TestFile_256, sErrorCode);
        std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);
        std::filesystem::remove_all(TestFile_Create, sErrorCode);
        std::filesystem::remove_all(TestFile_Recycle, sErrorCode);
        std::filesystem::remove_all(TestFile_Compression, sErrorCode);
    }
};

} //  namespace

