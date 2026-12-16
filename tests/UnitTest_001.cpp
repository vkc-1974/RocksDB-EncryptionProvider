#define BOOST_TEST_MODULE UnitTest_001

#ifdef WIN32
#include <winsock2.h>
#include <windows.h>
#endif //  WIN32

#include <cmath>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <new>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>
#include <rocksdb/env.h>
#include <boost/archive/binary_oarchive.hpp>
#include <boost/archive/binary_iarchive.hpp>
#include <boost/serialization/serialization.hpp>
#include <boost/test/unit_test.hpp>
#include "BaseUtils.h"
#include "AES_CTR_EncryptionProvider.h"
#include "PersistentQueue.h"

#undef BLOCK_ENCRYPT_DECRYPT_TESTS
#undef STREAM_ENCRYPT_DECRYPT_TESTS
#undef SIMPLE_SERIALIZE_DESERIALIZE_TESTS
#undef SIMPLE_PERSISTENT_QUEUE_TESTS
#undef CYCLIC_SIMPLE_PERSISTENT_QUEUE_TESTS
#undef CYCLIC_REOPEN_PERSISTENT_QUEUE_TESTS
#undef ENCRYPTION_HEADER_VALIDATION_TESTS
#undef PERSISTENT_QUEUE_ATOMICITY_TESTS
#undef PERSISTENT_QUEUE_CREATE_TESTS


/* Ok */
#define BLOCK_ENCRYPT_DECRYPT_TESTS
/* Ok */
#define STREAM_ENCRYPT_DECRYPT_TESTS
/* Ok */
#define SIMPLE_SERIALIZE_DESERIALIZE_TESTS
/* Ok, Memory leak is due to RocksDB singletone */
#define SIMPLE_PERSISTENT_QUEUE_TESTS
/* Ok, Memory leak is due to RocksDB singletone */
#define CYCLIC_SIMPLE_PERSISTENT_QUEUE_TESTS
/* Ok, Memory leak is due to RocksDB singletone */
#define CYCLIC_REOPEN_PERSISTENT_QUEUE_TESTS
/* Ok, Memory leak is due to RocksDB singletone */
#define CYCLIC_REOPEN_ENCRYPTED_PERSISTENT_QUEUE_TESTS
/* Ok */
#define ENCRYPTION_HEADER_VALIDATION_TESTS
/* Ok */
#define PERSISTENT_QUEUE_ATOMICITY_TESTS
/* Ok */
#define PERSISTENT_QUEUE_CREATE_TESTS

/**
 * @file UnitTest_001.cpp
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
std::string FromHex(const std::string& aHex)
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
 * @param[in] aDBFile Database path.
 * @param[in] aKey    Master key or an empty blob.
 *
 * @return The opened queue; fails the test if creation failed.
 */
template <typename Queue_t>
Queue_t OpenTestQueue(const std::filesystem::path& aDBFile,
                      const ROCKSDB_NAMESPACE::AESBlob& aKey)
{
    auto sResult = Queue_t::create(aDBFile, aKey);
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
constexpr std::size_t HeaderSize = 1024;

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
    ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider sProvider{ROCKSDB_NAMESPACE::AESBlob(aKey)};
    std::vector<char> sHeader(HeaderSize, 0);

    auto sStatus = sProvider.CreateNewPrefix(HeaderTestFileName,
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
    ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider sProvider{ROCKSDB_NAMESPACE::AESBlob(aKey)};
    ROCKSDB_NAMESPACE::Slice sPrefix(aHeader.data(), aSize);
    ROCKSDB_NAMESPACE::BlockAccessCipherStreamPtr_t sStream;

    return sProvider.CreateCipherStream(HeaderTestFileName,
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
    }
};

} //  namespace

// ======================================================================
#ifdef BLOCK_ENCRYPT_DECRYPT_TESTS
BOOST_AUTO_TEST_SUITE(Block_Encrypt_Decrypt_test_suite);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    doBlockEncryptDecryptTest(512, Key128, IV128);
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    doBlockEncryptDecryptTest(512, Key192, IV128);
}

BOOST_AUTO_TEST_CASE(test_case_003)
{
    doBlockEncryptDecryptTest(512, Key256, IV128);
}

BOOST_AUTO_TEST_CASE(test_case_004)
{
    //
    // `reset()` and the destructor must wipe the key material. The destructor
    // is checked with a placement-new object: the raw storage outlives the
    // object, so its bytes can be inspected without reading freed memory
    //
    ROCKSDB_NAMESPACE::AESBlob sBlob(Key128);
    BOOST_REQUIRE_EQUAL(sBlob.getLength(), Key128.size());
    BOOST_REQUIRE(std::memcmp(sBlob.getBlob().data(), Key128.data(), Key128.size()) == 0);

    sBlob.reset();
    BOOST_REQUIRE(sBlob.empty());
    BOOST_REQUIRE(std::all_of(sBlob.getBlob().begin(),
                              sBlob.getBlob().end(),
                              [](const unsigned char aByte) { return aByte == 0; }));

    alignas(ROCKSDB_NAMESPACE::AESBlob) unsigned char sStorage[sizeof(ROCKSDB_NAMESPACE::AESBlob)];
    std::memset(sStorage, 0xAA, sizeof(sStorage));

    std::size_t sBodyOffset = 0;
    {
        auto* sPlacementBlob = new (sStorage) ROCKSDB_NAMESPACE::AESBlob(Key192);
        BOOST_REQUIRE(std::memcmp(sPlacementBlob->getBlob().data(),
                                  Key192.data(),
                                  Key192.size()) == 0);
        sBodyOffset = static_cast<std::size_t>(
            reinterpret_cast<const unsigned char*>(sPlacementBlob->getBlob().data()) - sStorage);
        sPlacementBlob->~AESBlob();
    }

    //
    // The whole backing buffer (including the unused tail) must be zeroed
    //
    for (std::size_t sIdx = 0; sIdx < ROCKSDB_NAMESPACE::AESBlob::AESMaxBlobSize; sIdx++) {
        BOOST_REQUIRE_EQUAL(static_cast<int>(sStorage[sBodyOffset + sIdx]), 0);
    }
}

BOOST_AUTO_TEST_SUITE_END();
#endif //  BLOCK_ENCRYPT_DECRYPT_TESTS
// ======================================================================

// ======================================================================
#ifdef STREAM_ENCRYPT_DECRYPT_TESTS
BOOST_AUTO_TEST_SUITE(Stream_Encrypt_Decrypt_test_suite);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    const std::size_t sOffsets[] = { 0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 10, 110, 120, 130, 140, 150, 160 };
    for (const std::size_t& sOffset: sOffsets) {
        doStreamEncryptDecryptTest("test_case_001", sOffset, 1024, Key128, IV128);
    }
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    const std::size_t sOffsets[] = { 0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 10, 110, 120, 130, 140, 150, 160 };
    for (const std::size_t& sOffset: sOffsets) {
        doStreamEncryptDecryptTest("test_case_002", sOffset, 2048, Key128, IV128);
    }
}

BOOST_AUTO_TEST_CASE(test_case_003)
{
    const std::size_t sOffsets[] = { 0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 10, 110, 120, 130, 140, 150, 160 };
    for (const std::size_t& sOffset: sOffsets) {
        doStreamEncryptDecryptTest("test_case_003", sOffset, 4096, Key128, IV128);
    }
}

BOOST_AUTO_TEST_CASE(test_case_004)
{
    const std::size_t sOffsets[] = { 0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 10, 110, 120, 130, 140, 150, 160 };
    for (const std::size_t& sOffset: sOffsets) {
        doStreamEncryptDecryptTest("test_case_004", sOffset, 1024, Key192, IV128);
    }
}

BOOST_AUTO_TEST_CASE(test_case_005)
{
    const std::size_t sOffsets[] = { 0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 10, 110, 120, 130, 140, 150, 160 };
    for (const std::size_t& sOffset: sOffsets) {
        doStreamEncryptDecryptTest("test_case_005", sOffset, 2048, Key192, IV128);
    }
}

BOOST_AUTO_TEST_CASE(test_case_006)
{
    const std::size_t sOffsets[] = { 0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 10, 110, 120, 130, 140, 150, 160 };
    for (const std::size_t& sOffset: sOffsets) {
        doStreamEncryptDecryptTest("test_case_006", sOffset, 4096, Key192, IV128);
    }
}

BOOST_AUTO_TEST_CASE(test_case_007)
{
    const std::size_t sOffsets[] = { 0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 10, 110, 120, 130, 140, 150, 160 };
    for (const std::size_t& sOffset: sOffsets) {
        doStreamEncryptDecryptTest("test_case_007", sOffset, 1024, Key256, IV128);
    }
}

BOOST_AUTO_TEST_CASE(test_case_008)
{
    const std::size_t sOffsets[] = { 0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 10, 110, 120, 130, 140, 150, 160 };
    for (const std::size_t& sOffset: sOffsets) {
        doStreamEncryptDecryptTest("test_case_008", sOffset, 2048, Key256, IV128);
    }
}

BOOST_AUTO_TEST_CASE(test_case_009)
{
    const std::size_t sOffsets[] = { 0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 10, 110, 120, 130, 140, 150, 160 };
    for (const std::size_t& sOffset: sOffsets) {
        doStreamEncryptDecryptTest("test_case_009", sOffset, 4096, Key256, IV128);
    }
}
BOOST_AUTO_TEST_CASE(test_case_010)
{
    //
    // NIST SP 800-38A, F.5.1 CTR-AES128.Encrypt
    //
    doAESCTRKnownAnswerTest(
        "2b7e151628aed2a6abf7158809cf4f3c",
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710",
        "874d6191b620e3261bef6864990db6ce"
        "9806f66b7970fdff8617187bb9fffdff"
        "5ae4df3edbd5d35e5b4f09020db03eab"
        "1e031dda2fbe03d1792170a0f3009cee");
}

BOOST_AUTO_TEST_CASE(test_case_011)
{
    //
    // NIST SP 800-38A, F.5.2 CTR-AES192.Encrypt
    //
    doAESCTRKnownAnswerTest(
        "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710",
        "1abc932417521ca24f2b0459fe7e6e0b"
        "090339ec0aa6faefd5ccc2c6f4ce8e94"
        "1e36b26bd1ebc670d1bd1d665620abf7"
        "4f78a7f6d29809585a97daec58c6b050");
}

BOOST_AUTO_TEST_CASE(test_case_012)
{
    //
    // NIST SP 800-38A, F.5.3 CTR-AES256.Encrypt
    //
    doAESCTRKnownAnswerTest(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710",
        "601ec313775789a5b7a7f504bbf3d228"
        "f443e3ca4d62b59aca84e990cacaf5c5"
        "2b0930daa23de94ce87017ba2d84988d"
        "dfc9c58db67aada613c2dd08457941a6");
}

BOOST_AUTO_TEST_CASE(test_case_013)
{
    //
    // Property test: decrypt(encrypt(x)) == x for deterministic pseudo-random
    // sizes and file offsets across all key lengths
    //
    std::mt19937 sRng{0x5EED1234u};
    std::uniform_int_distribution<std::size_t> sSizeDist{1, 8192};
    std::uniform_int_distribution<std::uint64_t> sOffsetDist{0, 512};
    const std::string sKeys[] = { Key128, Key192, Key256 };

    for (int sIdx = 0; sIdx < 120; sIdx++) {
        doStreamRoundTripCheck(sKeys[static_cast<std::size_t>(sIdx) % 3],
                               IV128,
                               sOffsetDist(sRng),
                               sSizeDist(sRng));
    }
}

BOOST_AUTO_TEST_CASE(test_case_014)
{
    //
    // Boundary sizes (including 1, 15, 16, 17, 4095, 4096, 4097) and aligned
    // and unaligned offsets exercise partial blocks at both ends of a buffer
    //
    constexpr std::size_t sSizes[] = { 1, 2, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 4095, 4096, 4097 };
    constexpr std::uint64_t sOffsets[] = { 0, 1, 7, 15, 16, 17, 160 };
    const std::string sKeys[] = { Key128, Key192, Key256 };

    std::size_t sKeyIdx = 0;

    for (const std::size_t sSize: sSizes) {
        for (const std::uint64_t sOffset: sOffsets) {
            doStreamRoundTripCheck(sKeys[sKeyIdx % 3], IV128, sOffset, sSize);
            sKeyIdx++;
        }
    }
}

BOOST_AUTO_TEST_CASE(test_case_015)
{
    //
    // Stream and block cipher reject blobs whose usage/length is wrong: a
    // 24-byte key passed as an IV must not be silently truncated to 16 bytes
    //
    const auto sTryKeyAsIV = []() {
        ROCKSDB_NAMESPACE::AESBlob sKey(Key128);
        ROCKSDB_NAMESPACE::AESBlob sBadIV(Key192);
        ROCKSDB_NAMESPACE::AES_CTR_CipherStream sStream(sKey, sBadIV);
        (void)sStream;
    };
    BOOST_REQUIRE_THROW(sTryKeyAsIV(), std::invalid_argument);

    const auto sTryEmptyKey = []() {
        ROCKSDB_NAMESPACE::AESBlob sEmptyKey;
        ROCKSDB_NAMESPACE::AESBlob sIV(IV128);
        ROCKSDB_NAMESPACE::AES_CTR_CipherStream sStream(sEmptyKey, sIV);
        (void)sStream;
    };
    BOOST_REQUIRE_THROW(sTryEmptyKey(), std::invalid_argument);

    const auto sTryBadIVBlockCipher = []() {
        ROCKSDB_NAMESPACE::AESBlob sKey(Key128);
        ROCKSDB_NAMESPACE::AESBlob sBadIV(Key192);
        ROCKSDB_NAMESPACE::AESBlockCipher sCipher(sKey, sBadIV);
        (void)sCipher;
    };
    BOOST_REQUIRE_THROW(sTryBadIVBlockCipher(), std::invalid_argument);
}

BOOST_AUTO_TEST_SUITE_END();
#endif //  STREAM_ENCRYPT_DECRYPT_TESTS
// ======================================================================

// ======================================================================
#ifdef SIMPLE_SERIALIZE_DESERIALIZE_TESTS
BOOST_AUTO_TEST_SUITE(Simple_Serialize_Deserialize_test_suite);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    doSimpleSerializeDeserializeTest<Serializer, Deserializer>(16);
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    doSimpleSerializeDeserializeTest<Serializer, Deserializer>(24);
}

BOOST_AUTO_TEST_CASE(test_case_003)
{
    doSimpleSerializeDeserializeTest<Serializer, Deserializer>(32);
}

BOOST_AUTO_TEST_CASE(test_case_004)
{
    doCyclicSimpleSerializeDeserializeTest<Serializer, Deserializer>(16);
}

BOOST_AUTO_TEST_CASE(test_case_005)
{
    doCyclicSimpleSerializeDeserializeTest<Serializer, Deserializer>(24);
}

BOOST_AUTO_TEST_CASE(test_case_006)
{
    doCyclicSimpleSerializeDeserializeTest<Serializer, Deserializer>(32);
}

BOOST_AUTO_TEST_SUITE_END();
#endif //  SIMPLE_SERIALIZE_DESERIALIZE_TESTS
// ======================================================================

// ======================================================================
#ifdef SIMPLE_PERSISTENT_QUEUE_TESTS
BOOST_FIXTURE_TEST_SUITE(Simple_Persistent_Queue_test_suite,
                         TestSuiteFixture_PersistentQueue);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    constexpr std::size_t MaxRawDataSize = PersistentQueueLimits::RocksDBMaxRawDataSize;
    constexpr std::size_t BlockSize = ROCKSDB_NAMESPACE::AESBlockCipher::BlockSizeValue();

    doSimplePersistentQueueTest<Serializer, Deserializer, MaxRawDataSize, BlockSize>(TestFile_128);
}

BOOST_AUTO_TEST_SUITE_END();
#endif //  SIMPLE_PERSISTENT_QUEUE_TESTS
// ======================================================================

// ======================================================================
#ifdef CYCLIC_SIMPLE_PERSISTENT_QUEUE_TESTS
BOOST_FIXTURE_TEST_SUITE(Cyclic_Simple_Persistent_Queue_test_suite,
                         TestSuiteFixture_PersistentQueue);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    constexpr std::size_t MaxRawDataSize =PersistentQueueLimits::RocksDBMaxRawDataSize;
    constexpr std::size_t BlockSize = ROCKSDB_NAMESPACE::AESBlockCipher::BlockSizeValue();

    doCyclicSimplePersistentQueueTest<Serializer, Deserializer, MaxRawDataSize, BlockSize>(TestFile_128);
}

BOOST_AUTO_TEST_SUITE_END();
#endif //  CYCLIC_SIMPLE_PERSISTENT_QUEUE_TESTS
// ======================================================================

// ======================================================================
#ifdef CYCLIC_REOPEN_PERSISTENT_QUEUE_TESTS
BOOST_FIXTURE_TEST_SUITE(Cyclic_Reopen_Persistent_Queue_test_suite,
                         TestSuiteFixture_PersistentQueue);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    constexpr std::size_t MaxRawDataSize = PersistentQueueLimits::RocksDBMaxRawDataSize;
    constexpr std::size_t BlockSize = ROCKSDB_NAMESPACE::AESBlockCipher::BlockSizeValue();
    constexpr std::size_t MaxLoops = 1;

    ROCKSDB_NAMESPACE::AESBlob sEmptyKey;
    sEmptyKey.reset();

    doCyclicReopenPersistentQueueTest<Serializer, Deserializer, MaxRawDataSize, BlockSize>(sEmptyKey,
                                                                                           TestFile_128,
                                                                                           MaxLoops);
}

BOOST_AUTO_TEST_SUITE_END();
#endif //  CYCLIC_REOPEN_PERSISTENT_QUEUE_TESTS
// ======================================================================


// ======================================================================
#ifdef CYCLIC_REOPEN_ENCRYPTED_PERSISTENT_QUEUE_TESTS
BOOST_FIXTURE_TEST_SUITE(Cyclic_Reopen_Encrypted_Persistent_Queue_test_suite,
                         TestSuiteFixture_PersistentQueue);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    ///// constexpr std::size_t MaxRawDataSize = PersistentQueueLimits::RocksDBMaxRawDataSize;
    ///// constexpr std::size_t BlockSize = ROCKSDB_NAMESPACE::AESBlockCipher::BlockSizeValue();
    constexpr std::size_t MaxLoops = 256;

    ROCKSDB_NAMESPACE::AESBlob sKey(Key128);

    doCyclicReopenPersistentQueueTest<Serializer, Deserializer>(sKey,
                                                                TestFile_128,
                                                                MaxLoops);
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    ///// constexpr std::size_t MaxRawDataSize = PersistentQueueLimits::RocksDBMaxRawDataSize;
    ///// constexpr std::size_t BlockSize = ROCKSDB_NAMESPACE::AESBlockCipher::BlockSizeValue();
    constexpr std::size_t MaxLoops = 256;

    ROCKSDB_NAMESPACE::AESBlob sKey(Key192);

    doCyclicReopenPersistentQueueTest<Serializer, Deserializer>(sKey,
                                                                TestFile_192,
                                                                MaxLoops);
}

BOOST_AUTO_TEST_CASE(test_case_003)
{
    ///// constexpr std::size_t MaxRawDataSize = PersistentQueueLimits::RocksDBMaxRawDataSize;
    ///// constexpr std::size_t BlockSize = ROCKSDB_NAMESPACE::AESBlockCipher::BlockSizeValue();
    constexpr std::size_t MaxLoops = 256;

    ROCKSDB_NAMESPACE::AESBlob sKey(Key256);

    doCyclicReopenPersistentQueueTest<Serializer, Deserializer>(sKey,
                                                                TestFile_256,
                                                                MaxLoops);
}

BOOST_AUTO_TEST_SUITE_END();
#endif //  CYCLIC_REOPEN_ENCRYPTED_PERSISTENT_QUEUE_TESTS
// ======================================================================

// ======================================================================
#ifdef ENCRYPTION_HEADER_VALIDATION_TESTS
BOOST_AUTO_TEST_SUITE(Encryption_Header_Validation_test_suite);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    //
    // A valid header is parsed successfully and the resulting cipher
    // stream encrypts/decrypts data properly
    //
    ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider sProvider{ROCKSDB_NAMESPACE::AESBlob(Key128)};
    const std::vector<char> sHeader = MakeValidEncryptionHeader();

    BOOST_REQUIRE_EQUAL(sHeader.size(), HeaderSize);
    BOOST_REQUIRE(std::memcmp(sHeader.data(), "Encrypted", HeaderMagicLength) == 0);
    BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sHeader[HeaderVersionOffset]), HeaderVersion);
    BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sHeader[HeaderFlagsOffset]), 1);
    BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sHeader[HeaderWrapIVLengthOffset]), 16);
    BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sHeader[HeaderKeyLengthOffset]), 16);
    BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sHeader[HeaderIVLengthOffset128]), 16);

    ROCKSDB_NAMESPACE::Slice sPrefix(sHeader.data(), sHeader.size());
    ROCKSDB_NAMESPACE::BlockAccessCipherStreamPtr_t sStream;

    auto sStatus = sProvider.CreateCipherStream(HeaderTestFileName,
                                                ROCKSDB_NAMESPACE::EnvOptions(),
                                                sPrefix,
                                                &sStream);
    BOOST_REQUIRE(sStatus.ok());
    BOOST_REQUIRE(sStream != nullptr);

    std::vector<char> sPlainData(4096, 0);
    for (std::size_t sIdx = 0; sIdx < sPlainData.size(); sIdx++) {
        sPlainData[sIdx] = static_cast<char>('A' + (sIdx % 26));
    }
    std::vector<char> sEncryptedData = sPlainData;

    BOOST_REQUIRE(sStream->Encrypt(0, sEncryptedData.data(), sEncryptedData.size()).ok());
    BOOST_REQUIRE(std::memcmp(sEncryptedData.data(),
                              sPlainData.data(),
                              sPlainData.size()) != 0);

    BOOST_REQUIRE(sStream->Decrypt(0, sEncryptedData.data(), sEncryptedData.size()).ok());
    BOOST_REQUIRE(std::memcmp(sEncryptedData.data(),
                              sPlainData.data(),
                              sPlainData.size()) == 0);
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    //
    // Truncated headers must be rejected with `Corruption` (no exceptions,
    // no out-of-bound reads)
    //
    const std::vector<char> sHeader = MakeValidEncryptionHeader();
    const std::size_t sTruncatedSizes[] = { 0, 1, 8, 9, 10, 11, 26, 40, 58, 1023 };

    for (const std::size_t sSize: sTruncatedSizes) {
        const auto sStatus = TryCreateCipherStream(sHeader, sSize);
        BOOST_REQUIRE_MESSAGE(sStatus.ok() == false,
                              "header of [" << sSize << "] bytes must be rejected");
        BOOST_REQUIRE(sStatus.IsCorruption());
    }
}

BOOST_AUTO_TEST_CASE(test_case_003)
{
    //
    // Unsupported key lengths in the header must be rejected
    // (note: 12 is a valid IV length but not a valid key length)
    //
    const unsigned char sKeyLengths[] = { 0, 1, 12, 20, 33, 255 };

    for (const unsigned char sKeyLength: sKeyLengths) {
        std::vector<char> sHeader = MakeValidEncryptionHeader();
        sHeader[HeaderKeyLengthOffset] = static_cast<char>(sKeyLength);

        const auto sStatus = TryCreateCipherStream(sHeader, sHeader.size());
        BOOST_REQUIRE_MESSAGE(sStatus.ok() == false,
                              "key length [" << static_cast<int>(sKeyLength)
                                             << "] must be rejected");
        BOOST_REQUIRE(sStatus.IsCorruption());
    }
}

BOOST_AUTO_TEST_CASE(test_case_004)
{
    //
    // Only 16-byte IV is supported by the CTR cipher stream
    //
    const unsigned char sIVLengths[] = { 0, 1, 12, 15, 17, 32, 255 };

    for (const unsigned char sIVLength: sIVLengths) {
        std::vector<char> sHeader = MakeValidEncryptionHeader();
        sHeader[HeaderIVLengthOffset128] = static_cast<char>(sIVLength);

        const auto sStatus = TryCreateCipherStream(sHeader, sHeader.size());
        BOOST_REQUIRE_MESSAGE(sStatus.ok() == false,
                              "IV length [" << static_cast<int>(sIVLength)
                                            << "] must be rejected");
        BOOST_REQUIRE(sStatus.IsCorruption());
    }
}

BOOST_AUTO_TEST_CASE(test_case_005)
{
    //
    // Non-zero data in the header padding indicates corruption
    //
    std::vector<char> sHeader = MakeValidEncryptionHeader();
    sHeader[HeaderHmacOffset - 1] = 0x7F;

    const auto sStatus = TryCreateCipherStream(sHeader, sHeader.size());
    BOOST_REQUIRE(sStatus.ok() == false);
    BOOST_REQUIRE(sStatus.IsCorruption());
}

BOOST_AUTO_TEST_CASE(test_case_006)
{
    //
    // Random single-byte mutations of a valid header must never throw;
    // the result is either a valid stream or a `Status` (regression test
    // for "exceptions must not propagate out of the provider")
    //
    const std::vector<char> sValidHeader = MakeValidEncryptionHeader();
    const unsigned char sMutationValues[] = { 0x00, 0x01, 0xFF };

    for (std::size_t sOffset = 0; sOffset < sValidHeader.size(); sOffset++) {
        for (const unsigned char sMutationValue: sMutationValues) {
            std::vector<char> sHeader = sValidHeader;
            sHeader[sOffset] = static_cast<char>(
                static_cast<unsigned char>(sHeader[sOffset]) ^ sMutationValue);

            ROCKSDB_NAMESPACE::Status sStatus;
            try {
                sStatus = TryCreateCipherStream(sHeader, sHeader.size());
            } catch (const std::exception& aException) {
                BOOST_FAIL("exception escaped at header offset [" << sOffset
                                                                  << "]: " << aException.what());
            } catch (...) {
                BOOST_FAIL("unknown exception escaped at header offset [" << sOffset << "]");
            }

            BOOST_REQUIRE_MESSAGE(sStatus.ok() || sStatus.IsCorruption() || sStatus.IsIOError(),
                                  "unexpected status [" << sStatus.ToString()
                                                        << "] at offset [" << sOffset << "]");
        }
    }
}

BOOST_AUTO_TEST_CASE(test_case_007)
{
    //
    // `AESBlob::TryCreate` never throws and does not modify the destination
    // blob on failure
    //
    const unsigned char sData[ROCKSDB_NAMESPACE::AESBlob::AESMaxBlobSize] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F
    };

    const std::size_t sSupportedLengths[] = { 16, 24, 32 };

    for (const std::size_t sLength: sSupportedLengths) {
        ROCKSDB_NAMESPACE::AESBlob sBlob;
        BOOST_REQUIRE(ROCKSDB_NAMESPACE::AESBlob::TryCreate(sData, sLength, sBlob) == true);
        BOOST_REQUIRE_EQUAL(sBlob.getLength(), sLength);
        BOOST_REQUIRE(std::equal(sData, sData + sLength, sBlob.getBlob().cbegin()));
    }

    ROCKSDB_NAMESPACE::AESBlob sExpectedBlob;
    BOOST_REQUIRE(ROCKSDB_NAMESPACE::AESBlob::TryCreate(sData, 16, sExpectedBlob) == true);

    const std::size_t sUnsupportedLengths[] = { 0, 1, 11, 12, 13, 15, 17, 20, 23, 25, 31, 33, 64 };

    for (const std::size_t sLength: sUnsupportedLengths) {
        ROCKSDB_NAMESPACE::AESBlob sBlob = sExpectedBlob;

        BOOST_REQUIRE(ROCKSDB_NAMESPACE::AESBlob::TryCreate(sData, sLength, sBlob) == false);
        BOOST_REQUIRE_EQUAL(sBlob.getLength(), sExpectedBlob.getLength());
        BOOST_REQUIRE(sBlob.getBlob() == sExpectedBlob.getBlob());
    }

    ROCKSDB_NAMESPACE::AESBlob sBlob = sExpectedBlob;
    BOOST_REQUIRE(ROCKSDB_NAMESPACE::AESBlob::TryCreate(nullptr, 16, sBlob) == false);
    BOOST_REQUIRE(sBlob.getBlob() == sExpectedBlob.getBlob());

    //
    // Usage-aware construction: an IV blob is always a 128-bit CTR counter,
    // while a key blob can be 16/24/32 bytes
    //
    const std::size_t sUnsupportedIVLengths[] = { 0, 1, 12, 15, 17, 24, 32 };

    for (const std::size_t sLength: sUnsupportedIVLengths) {
        ROCKSDB_NAMESPACE::AESBlob sIVBlob = sExpectedBlob;

        BOOST_REQUIRE(ROCKSDB_NAMESPACE::AESBlob::TryCreate(
                          sData,
                          sLength,
                          ROCKSDB_NAMESPACE::AESBlob::BlobUsage::IV,
                          sIVBlob) == false);
        BOOST_REQUIRE_EQUAL(sIVBlob.getLength(), sExpectedBlob.getLength());
        BOOST_REQUIRE(sIVBlob.getBlob() == sExpectedBlob.getBlob());
    }

    for (const std::size_t sLength: sSupportedLengths) {
        ROCKSDB_NAMESPACE::AESBlob sKeyBlob;
        BOOST_REQUIRE(ROCKSDB_NAMESPACE::AESBlob::TryCreate(
                          sData,
                          sLength,
                          ROCKSDB_NAMESPACE::AESBlob::BlobUsage::Key,
                          sKeyBlob) == true);
        BOOST_REQUIRE_EQUAL(sKeyBlob.getLength(), sLength);
    }

    ROCKSDB_NAMESPACE::AESBlob sIVBlob;
    BOOST_REQUIRE(ROCKSDB_NAMESPACE::AESBlob::TryCreate(
                      sData,
                      ROCKSDB_NAMESPACE::AESBlob::AESMaxIVLength,
                      ROCKSDB_NAMESPACE::AESBlob::BlobUsage::IV,
                      sIVBlob) == true);
    BOOST_REQUIRE_EQUAL(sIVBlob.getLength(), ROCKSDB_NAMESPACE::AESBlob::AESMaxIVLength);

    //
    // Default-constructed blob is empty (no uninitialized state)
    //
    const ROCKSDB_NAMESPACE::AESBlob sEmptyBlob;
    BOOST_REQUIRE(sEmptyBlob.empty() == true);
    BOOST_REQUIRE_EQUAL(sEmptyBlob.getLength(), 0);
}

BOOST_AUTO_TEST_CASE(test_case_009)
{
    //
    // `AESBlob::ValidateLength` matrix: keys are 16/24/32 bytes, an IV is
    // exactly the 128-bit CTR counter block (16 bytes)
    //
    const std::size_t sLengths[] = { 0, 1, 11, 12, 15, 16, 17, 24, 32, 33 };

    for (const std::size_t sLength: sLengths) {
        const bool sIsValidKey = (sLength == 16 || sLength == 24 || sLength == 32);
        const bool sIsValidIV = (sLength == 16);

        BOOST_REQUIRE_EQUAL(ROCKSDB_NAMESPACE::AESBlob::ValidateLength(
                                sLength,
                                ROCKSDB_NAMESPACE::AESBlob::BlobUsage::Key),
                            sIsValidKey);
        BOOST_REQUIRE_EQUAL(ROCKSDB_NAMESPACE::AESBlob::ValidateLength(
                                sLength,
                                ROCKSDB_NAMESPACE::AESBlob::BlobUsage::IV),
                            sIsValidIV);
    }
}

BOOST_AUTO_TEST_CASE(test_case_008)
{
    //
    // A prefix without the encryption magic is rejected as `Corruption`
    //
    std::vector<char> sHeader(HeaderSize, 0);
    BOOST_REQUIRE(TryCreateCipherStream(sHeader, sHeader.size()).IsCorruption());

    std::fill(sHeader.begin(), sHeader.end(), static_cast<char>(0xFF));
    BOOST_REQUIRE(TryCreateCipherStream(sHeader, sHeader.size()).IsCorruption());
}

BOOST_AUTO_TEST_CASE(test_case_010)
{
    //
    // Only the supported format version is accepted
    //
    std::vector<char> sHeader = MakeValidEncryptionHeader();
    sHeader[HeaderVersionOffset] = static_cast<char>(1);

    const auto sStatus = TryCreateCipherStream(sHeader, sHeader.size());
    BOOST_REQUIRE(sStatus.ok() == false);
    BOOST_REQUIRE(sStatus.IsCorruption());
}

BOOST_AUTO_TEST_CASE(test_case_011)
{
    //
    // A valid-length header with a tampered file IV is rejected by the HMAC,
    // i.e. header authentication is really applied (not just length checks)
    //
    std::vector<char> sHeader = MakeValidEncryptionHeader();
    sHeader[HeaderIVOffset128] ^= 0x01;

    const auto sStatus = TryCreateCipherStream(sHeader, sHeader.size());
    BOOST_REQUIRE(sStatus.ok() == false);
    BOOST_REQUIRE(sStatus.IsCorruption());
}

BOOST_AUTO_TEST_CASE(test_case_012)
{
    //
    // A header created with one master key cannot be opened with another key
    //
    const std::vector<char> sHeader = MakeValidEncryptionHeader(Key128);

    const auto sStatus = TryCreateCipherStream(sHeader, sHeader.size(), Key192);
    BOOST_REQUIRE(sStatus.ok() == false);
    BOOST_REQUIRE(sStatus.IsCorruption());
}

BOOST_AUTO_TEST_CASE(test_case_013)
{
    //
    // The header is intentionally not bound to the file name: RocksDB creates
    // files under a temporary name and renames them afterwards, so a header
    // must remain usable after a rename
    //
    const std::vector<char> sHeader = MakeValidEncryptionHeader(Key128);

    ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider sProvider{ROCKSDB_NAMESPACE::AESBlob(Key128)};
    ROCKSDB_NAMESPACE::Slice sPrefix(sHeader.data(), sHeader.size());
    ROCKSDB_NAMESPACE::BlockAccessCipherStreamPtr_t sStream;

    const auto sStatus = sProvider.CreateCipherStream("another_test_file",
                                                      ROCKSDB_NAMESPACE::EnvOptions(),
                                                      sPrefix,
                                                      &sStream);
    BOOST_REQUIRE(sStatus.ok());
    BOOST_REQUIRE(sStream != nullptr);
}

BOOST_AUTO_TEST_CASE(test_case_014)
{
    //
    // Every header gets a fresh wrap IV and a fresh file key (thus a different
    // wrapped key and HMAC), while the master key id stays stable
    //
    const std::vector<char> sHeader1 = MakeValidEncryptionHeader(Key128);
    const std::vector<char> sHeader2 = MakeValidEncryptionHeader(Key128);

    BOOST_REQUIRE(std::memcmp(sHeader1.data() + HeaderWrapIVOffset,
                              sHeader2.data() + HeaderWrapIVOffset,
                              16) != 0);
    BOOST_REQUIRE(std::memcmp(sHeader1.data() + HeaderKeyOffset,
                              sHeader2.data() + HeaderKeyOffset,
                              16) != 0);
    BOOST_REQUIRE(std::memcmp(sHeader1.data() + HeaderHmacOffset,
                              sHeader2.data() + HeaderHmacOffset,
                              HeaderSize - HeaderHmacOffset) != 0);
    BOOST_REQUIRE(std::memcmp(sHeader1.data() + HeaderKeyIdOffset,
                              sHeader2.data() + HeaderKeyIdOffset,
                              4) == 0);

    //
    // A different master key produces a different key id and a header that
    // opens only with that key
    //
    const std::vector<char> sHeader3 = MakeValidEncryptionHeader(Key192);

    BOOST_REQUIRE(std::memcmp(sHeader1.data() + HeaderKeyIdOffset,
                              sHeader3.data() + HeaderKeyIdOffset,
                              4) != 0);
    BOOST_REQUIRE(TryCreateCipherStream(sHeader3, sHeader3.size(), Key192).ok());
}

BOOST_AUTO_TEST_SUITE_END();
#endif //  ENCRYPTION_HEADER_VALIDATION_TESTS
// ======================================================================

// ======================================================================
#ifdef PERSISTENT_QUEUE_ATOMICITY_TESTS
BOOST_AUTO_TEST_SUITE(PersistentQueue_Atomicity_test_suite);

namespace
{
using AtomicityQueue_t = PersistentQueue<TestData,
                                         Serializer,
                                         Deserializer,
                                         PersistentQueueLimits::RocksDBMaxRawDataSize,
                                         PersistentQueueLimits::RecomendedAlignment>;

constexpr std::size_t TestArraySize = sizeof(TestArray) / sizeof(TestArray[0]);

/**
 * @brief Deserializer which always rejects the stored bytes.
 *
 * Emulates a corrupted queue element (or a payload written by an incompatible
 * version) so that `fetch()` is required to report `Error` instead of hanging.
 */
class FailingDeserializer
{
public:
    /**
     * @brief Rejects any input.
     *
     * @return Always `false`.
     */
    bool operator()(const void* /* aRawData */,
                    const std::size_t /* aRawDataSize */,
                    const std::size_t /* aAlignment */,
                    TestData& /* aValue */)
    {
        return false;
    }
};

/// @brief Queue type whose deserializer always fails.
using FailingQueue_t = PersistentQueue<TestData,
                                       Serializer,
                                       FailingDeserializer,
                                       PersistentQueueLimits::RocksDBMaxRawDataSize,
                                       PersistentQueueLimits::RecomendedAlignment>;
} // namespace

BOOST_AUTO_TEST_CASE(test_case_001)
{
    //
    // Values, HEAD and TAIL are written atomically, so after a close/reopen
    // the queue size, order and append position must be preserved
    //
    std::error_code sErrorCode;
    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);

    ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        AtomicityQueue_t sQueue = OpenTestQueue<AtomicityQueue_t>(TestFile_Atomicity, sEmptyKey);

        for (const auto& sValue: TestArray) {
            BOOST_REQUIRE(sQueue.enqueue(sValue) == true);
        }
    }

    {
        AtomicityQueue_t sQueue = OpenTestQueue<AtomicityQueue_t>(TestFile_Atomicity, sEmptyKey);
        BOOST_REQUIRE_EQUAL(sQueue.size(), TestArraySize);

        TestData sValue;
        for (std::size_t sIdx = 0; sIdx < 5; sIdx++) {
            BOOST_REQUIRE(sQueue.get(sValue) == true);
            BOOST_REQUIRE(sValue.field1_ == TestArray[sIdx].field1_);
            BOOST_REQUIRE(sQueue.pop() == true);
        }

        BOOST_REQUIRE(sQueue.enqueue(TestArray[0]) == true);
        BOOST_REQUIRE(sQueue.enqueue(TestArray[1]) == true);
    }

    {
        AtomicityQueue_t sQueue = OpenTestQueue<AtomicityQueue_t>(TestFile_Atomicity, sEmptyKey);
        BOOST_REQUIRE_EQUAL(sQueue.size(), TestArraySize - 5 + 2);

        TestData sValue;
        for (std::size_t sIdx = 5; sIdx < TestArraySize; sIdx++) {
            BOOST_REQUIRE(sQueue.get(sValue) == true);
            BOOST_REQUIRE(sValue.field1_ == TestArray[sIdx].field1_);
            BOOST_REQUIRE(sQueue.pop() == true);
        }

        for (std::size_t sIdx = 0; sIdx < 2; sIdx++) {
            BOOST_REQUIRE(sQueue.get(sValue) == true);
            BOOST_REQUIRE(sValue.field1_ == TestArray[sIdx].field1_);
            BOOST_REQUIRE(sQueue.pop() == true);
        }

        BOOST_REQUIRE(sQueue.empty() == true);
    }

    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    //
    // `pop()` deletes the value and updates HEAD atomically, so after a reopen
    // the next element is the one that was behind the popped one
    //
    std::error_code sErrorCode;
    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);

    ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        AtomicityQueue_t sQueue = OpenTestQueue<AtomicityQueue_t>(TestFile_Atomicity, sEmptyKey);
        BOOST_REQUIRE(sQueue.enqueue(TestArray[0]) == true);
        BOOST_REQUIRE(sQueue.enqueue(TestArray[1]) == true);
        BOOST_REQUIRE(sQueue.enqueue(TestArray[2]) == true);

        TestData sValue;
        BOOST_REQUIRE(sQueue.get(sValue) == true);
        BOOST_REQUIRE(sValue.field1_ == TestArray[0].field1_);
        BOOST_REQUIRE(sQueue.pop() == true);
    }

    {
        AtomicityQueue_t sQueue = OpenTestQueue<AtomicityQueue_t>(TestFile_Atomicity, sEmptyKey);
        BOOST_REQUIRE_EQUAL(sQueue.size(), 2);

        TestData sValue;
        BOOST_REQUIRE(sQueue.get(sValue) == true);
        BOOST_REQUIRE(sValue.field1_ == TestArray[1].field1_);
        BOOST_REQUIRE(sQueue.pop() == true);

        BOOST_REQUIRE(sQueue.get(sValue) == true);
        BOOST_REQUIRE(sValue.field1_ == TestArray[2].field1_);
        BOOST_REQUIRE(sQueue.pop() == true);

        BOOST_REQUIRE(sQueue.empty() == true);
    }

    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);
}

BOOST_AUTO_TEST_CASE(test_case_003)
{
    //
    // A fully drained queue can be reused after a reopen (HEAD == TAIL)
    //
    std::error_code sErrorCode;
    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);

    ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        AtomicityQueue_t sQueue = OpenTestQueue<AtomicityQueue_t>(TestFile_Atomicity, sEmptyKey);
        BOOST_REQUIRE(sQueue.enqueue(TestArray[0]) == true);

        TestData sValue;
        BOOST_REQUIRE(sQueue.get(sValue) == true);
        BOOST_REQUIRE(sQueue.pop() == true);
        BOOST_REQUIRE(sQueue.empty() == true);
    }

    {
        AtomicityQueue_t sQueue = OpenTestQueue<AtomicityQueue_t>(TestFile_Atomicity, sEmptyKey);
        BOOST_REQUIRE(sQueue.empty() == true);
        BOOST_REQUIRE_EQUAL(sQueue.size(), 0);

        BOOST_REQUIRE(sQueue.enqueue(TestArray[1]) == true);

        TestData sValue;
        BOOST_REQUIRE(sQueue.get(sValue) == true);
        BOOST_REQUIRE(sValue.field1_ == TestArray[1].field1_);
        BOOST_REQUIRE(sQueue.pop() == true);
        BOOST_REQUIRE(sQueue.empty() == true);
    }

    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);
}

BOOST_AUTO_TEST_CASE(test_case_004)
{
    //
    // A malformed counter (wrong size) must be rejected instead of being
    // reinterpreted as a raw integer
    //
    std::error_code sErrorCode;
    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);

    ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        AtomicityQueue_t sQueue = OpenTestQueue<AtomicityQueue_t>(TestFile_Atomicity, sEmptyKey);
        BOOST_REQUIRE(sQueue.enqueue(TestArray[0]) == true);
    }

    {
        rocksdb::Options sOptions;
        sOptions.create_if_missing = false;
        std::unique_ptr<rocksdb::DB> sDB;

        auto sStatus = rocksdb::DB::Open(sOptions, TestFile_Atomicity, &sDB);
        BOOST_REQUIRE(sStatus.ok());

        rocksdb::WriteOptions sWriteOptions;
        sWriteOptions.sync = true;
        sStatus = sDB->Put(sWriteOptions, "meta:HEAD", "xx");
        BOOST_REQUIRE(sStatus.ok());
    }

    const auto sResult = AtomicityQueue_t::create(TestFile_Atomicity, sEmptyKey);
    BOOST_REQUIRE(sResult.has_value() == false);
    BOOST_REQUIRE(sResult.error().find("malformed") != std::string::npos);

    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);
}

BOOST_AUTO_TEST_CASE(test_case_005)
{
    //
    // `close()` releases the database gracefully; subsequent operations fail
    // instead of touching a dangling handle, and the data survives a reopen
    //
    std::error_code sErrorCode;
    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);

    ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        AtomicityQueue_t sQueue = OpenTestQueue<AtomicityQueue_t>(TestFile_Atomicity, sEmptyKey);
        BOOST_REQUIRE(sQueue.enqueue(TestArray[0]) == true);

        sQueue.close();
        sQueue.close(); // idempotent

        BOOST_REQUIRE(sQueue.flush() == true);
        BOOST_REQUIRE(sQueue.empty() == false);
        BOOST_REQUIRE_EQUAL(sQueue.size(), 1);

        TestData sValue;
        BOOST_REQUIRE(sQueue.get(sValue) == false);
        BOOST_REQUIRE(sQueue.pop() == false);
        BOOST_REQUIRE(sQueue.enqueue(TestArray[1]) == false);
    }

    {
        AtomicityQueue_t sQueue = OpenTestQueue<AtomicityQueue_t>(TestFile_Atomicity, sEmptyKey);
        BOOST_REQUIRE_EQUAL(sQueue.size(), 1);

        TestData sValue;
        BOOST_REQUIRE(sQueue.get(sValue) == true);
        BOOST_REQUIRE(sValue.field1_ == TestArray[0].field1_);
        BOOST_REQUIRE(sQueue.pop() == true);
        BOOST_REQUIRE(sQueue.empty() == true);
    }

    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);
}

BOOST_AUTO_TEST_CASE(test_case_006)
{
    //
    // `fetch()` distinguishes an empty queue from a failed read/deserialization:
    // a corrupted head element yields `Error` (so a reader can exit instead of
    // spinning), the element stays in place, and `get()` still returns false
    //
    std::error_code sErrorCode;
    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);

    ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        FailingQueue_t sQueue = OpenTestQueue<FailingQueue_t>(TestFile_Atomicity, sEmptyKey);
        BOOST_REQUIRE(sQueue.enqueue(TestArray[0]) == true);

        TestData sValue;
        BOOST_REQUIRE(sQueue.fetch(sValue) == FailingQueue_t::FetchResult::Error);
        BOOST_REQUIRE(sQueue.get(sValue) == false);
        BOOST_REQUIRE(sQueue.empty() == false);
        BOOST_REQUIRE_EQUAL(sQueue.size(), 1);

        BOOST_REQUIRE(sQueue.pop() == true);
        BOOST_REQUIRE(sQueue.fetch(sValue) == FailingQueue_t::FetchResult::Empty);
    }

    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);
}

BOOST_AUTO_TEST_SUITE_END();
#endif //  PERSISTENT_QUEUE_ATOMICITY_TESTS
// ======================================================================

// ======================================================================
#ifdef PERSISTENT_QUEUE_CREATE_TESTS
BOOST_FIXTURE_TEST_SUITE(PersistentQueue_Create_test_suite,
                         TestSuiteFixture_PersistentQueue);

namespace
{
using CreateQueue_t = PersistentQueue<TestData,
                                      Serializer,
                                      Deserializer,
                                      PersistentQueueLimits::RocksDBMaxRawDataSize,
                                      PersistentQueueLimits::RecomendedAlignment>;
} // namespace

BOOST_AUTO_TEST_CASE(test_case_001)
{
    //
    // An unsupported master key length is reported as an error result without
    // throwing and without touching the database path
    //
    std::error_code sErrorCode;
    std::filesystem::remove_all(TestFile_Create, sErrorCode);

    ROCKSDB_NAMESPACE::AESBlob sBadKey;
    sBadKey.setLength(12);

    const auto sResult = CreateQueue_t::create(TestFile_Create, sBadKey);
    BOOST_REQUIRE(sResult.has_value() == false);
    BOOST_REQUIRE(sResult.error().find("key") != std::string::npos);
    BOOST_REQUIRE(std::filesystem::exists(TestFile_Create, sErrorCode) == false);
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    //
    // A database open failure is returned as an error message, not an
    // exception
    //
    const std::filesystem::path sMissingParent =
        std::filesystem::path("fifo_queue_create_missing") / "queue.db";

    std::error_code sErrorCode;
    std::filesystem::remove_all(sMissingParent.parent_path(), sErrorCode);

    ROCKSDB_NAMESPACE::AESBlob sEmptyKey;
    const auto sResult = CreateQueue_t::create(sMissingParent, sEmptyKey);

    BOOST_REQUIRE(sResult.has_value() == false);
    BOOST_REQUIRE(sResult.error().find("DB::Open") != std::string::npos);

    std::filesystem::remove_all(sMissingParent.parent_path(), sErrorCode);
}

BOOST_AUTO_TEST_CASE(test_case_003)
{
    //
    // Opening an encrypted queue with a different master key fails during
    // create() and is reported as an error result
    //
    std::error_code sErrorCode;
    std::filesystem::remove_all(TestFile_Create, sErrorCode);

    {
        auto sResult = CreateQueue_t::create(TestFile_Create,
                                             ROCKSDB_NAMESPACE::AESBlob(Key128));
        BOOST_REQUIRE(sResult.has_value() == true);
        BOOST_REQUIRE((*sResult).enqueue(TestArray[0]) == true);
    }

    const auto sResult = CreateQueue_t::create(TestFile_Create,
                                               ROCKSDB_NAMESPACE::AESBlob(Key192));
    BOOST_REQUIRE(sResult.has_value() == false);
    BOOST_REQUIRE(sResult.error().empty() == false);
}

BOOST_AUTO_TEST_CASE(test_case_004)
{
    //
    // A queue obtained from create() can be moved; the moved-from object stays
    // safely closed and destructible, and the moved queue keeps its data
    //
    std::error_code sErrorCode;
    std::filesystem::remove_all(TestFile_Create, sErrorCode);

    ROCKSDB_NAMESPACE::AESBlob sEmptyKey;
    auto sResult = CreateQueue_t::create(TestFile_Create, sEmptyKey);
    BOOST_REQUIRE(sResult.has_value() == true);

    CreateQueue_t sQueue = std::move(*sResult);
    BOOST_REQUIRE(sQueue.enqueue(TestArray[0]) == true);

    TestData sValue;
    BOOST_REQUIRE((*sResult).get(sValue) == false);
    BOOST_REQUIRE((*sResult).pop() == false);
    BOOST_REQUIRE((*sResult).enqueue(TestArray[1]) == false);
    BOOST_REQUIRE((*sResult).flush() == true);

    sQueue.close();

    auto sReopened = CreateQueue_t::create(TestFile_Create, sEmptyKey);
    BOOST_REQUIRE(sReopened.has_value() == true);
    BOOST_REQUIRE_EQUAL((*sReopened).size(), 1);
    BOOST_REQUIRE((*sReopened).get(sValue) == true);
    BOOST_REQUIRE(sValue.field1_ == TestArray[0].field1_);
    BOOST_REQUIRE((*sReopened).pop() == true);
    BOOST_REQUIRE((*sReopened).empty() == true);
}

BOOST_AUTO_TEST_SUITE_END();
#endif //  PERSISTENT_QUEUE_CREATE_TESTS
// ======================================================================
