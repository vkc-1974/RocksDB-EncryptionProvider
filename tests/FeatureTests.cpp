#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>
#include <openssl/evp.h>
#include <rocksdb/db.h>
#include <rocksdb/options.h>
#include "AES_CTR_CipherStream.h"
#include "AES_CTR_EncryptionProvider.h"
#include "AES_CTR_Internal.h"
#include "BaseUtils.h"
#include "PersistentQueue.h"
#include "PersistenceQueueMessage.h"

/**
 * @file FeatureTests.cpp
 * @brief Additional unit tests for provider options, payload versioning,
 *        internal counter helpers, serialization hardening and stream helpers.
 */

namespace
{
/// @brief AES-128 test key.
const std::string FeatureKey128 = "0123456789ABCDEF";

/// @brief AES-192 test key.
const std::string FeatureKey192 = "0123456789ABCDEFfedcba98";

/// @brief Database path for provider-option queue tests.
constexpr char FeatureFileOptions[] = "fifo_queue.feature.options.db";

/// @brief Database path for payload-version queue tests.
constexpr char FeatureFileVersion[] = "fifo_queue.feature.version.db";

/// @brief Database path for serialization-error queue tests.
constexpr char FeatureFileSerialization[] = "fifo_queue.feature.serialization.db";

/**
 * @brief Encodes a queue counter as an 8-byte big-endian string.
 *
 * @param[in] aValue Counter value.
 *
 * @return Fixed-size big-endian representation.
 */
std::string EncodeCounter(const std::uint64_t aValue)
{
    std::string sResult(sizeof(aValue), '\0');

    for (std::size_t sIdx = 0; sIdx < sizeof(aValue); ++sIdx) {
        const std::size_t sShift = 8 * (sizeof(aValue) - 1 - sIdx);
        sResult[sIdx] = static_cast<char>((aValue >> sShift) & 0xFF);
    }

    return sResult;
}

/// @brief Maximum element size of the CLI-message queue used in tests.
constexpr std::size_t FeatureMaxRawDataSize = 3 * 1024 * 1024;

/// @brief Alignment used by the CLI-style test queue (AES block size).
constexpr std::size_t FeatureAlignment = 16;

/// @brief Queue type matching the CLI applications.
using FeatureQueue_t = PersistentQueue<PersistenceQueueMessage,
                                       PersistenceQueueMessageSerializer,
                                       PersistenceQueueMessageDeserializer,
                                       FeatureMaxRawDataSize,
                                       FeatureAlignment>;

/**
 * @brief Removes a test database path without throwing.
 *
 * @param[in] aPath Path to remove recursively.
 */
void RemoveFeaturePath(const std::filesystem::path& aPath)
{
    std::error_code sErrorCode;
    std::filesystem::remove_all(aPath, sErrorCode);
}

/**
 * @brief Opens a RocksDB database directly for metadata manipulation.
 *
 * @param[in] aPath Database directory.
 *
 * @return Open database handle.
 */
std::unique_ptr<rocksdb::DB> OpenRawDatabase(const std::filesystem::path& aPath)
{
    rocksdb::Options sOptions;
    sOptions.create_if_missing = false;
    std::unique_ptr<rocksdb::DB> sDB;
    const auto sStatus = rocksdb::DB::Open(sOptions, aPath.string(), &sDB);
    BOOST_REQUIRE_MESSAGE(sStatus.ok(),
                          "Raw DB open failed: [" << sStatus.ToString() << "]");
    return sDB;
}

/**
 * @brief Reads a raw RocksDB value.
 *
 * @param[in]  aPath  Database directory.
 * @param[in]  aKey   Key to read.
 * @param[out] aValue Decoded value.
 *
 * @return `true` if the key exists, `false` otherwise.
 */
bool RawGetValue(const std::filesystem::path& aPath,
                 const std::string& aKey,
                 std::string& aValue)
{
    auto sDB = OpenRawDatabase(aPath);
    const auto sStatus = sDB->Get(rocksdb::ReadOptions(), aKey, &aValue);
    if (sStatus.IsNotFound()) {
        return false;
    }
    BOOST_REQUIRE_MESSAGE(sStatus.ok(),
                          "Raw DB get failed: [" << sStatus.ToString() << "]");
    return true;
}

/**
 * @brief Writes a raw RocksDB value synchronously.
 *
 * @param[in] aPath  Database directory.
 * @param[in] aKey   Key to write.
 * @param[in] aValue Value bytes.
 */
void RawPutValue(const std::filesystem::path& aPath,
                 const std::string& aKey,
                 const std::string& aValue)
{
    auto sDB = OpenRawDatabase(aPath);
    rocksdb::WriteOptions sWriteOptions;
    sWriteOptions.sync = true;
    const auto sStatus = sDB->Put(sWriteOptions, aKey, aValue);
    BOOST_REQUIRE_MESSAGE(sStatus.ok(),
                          "Raw DB put failed: [" << sStatus.ToString() << "]");
}

/**
 * @brief Deletes a raw RocksDB key synchronously.
 *
 * @param[in] aPath Database directory.
 * @param[in] aKey  Key to delete.
 */
void RawDeleteValue(const std::filesystem::path& aPath,
                    const std::string& aKey)
{
    auto sDB = OpenRawDatabase(aPath);
    rocksdb::WriteOptions sWriteOptions;
    sWriteOptions.sync = true;
    const auto sStatus = sDB->Delete(sWriteOptions, aKey);
    BOOST_REQUIRE_MESSAGE(sStatus.ok(),
                          "Raw DB delete failed: [" << sStatus.ToString() << "]");
}

/**
 * @brief Builds a representative persistence-queue message.
 *
 * @return Filled message with distinct field values.
 */
PersistenceQueueMessage MakeFeatureMessage()
{
    PersistenceQueueMessage sMessage;
    sMessage.field1_ = "feature-message";
    sMessage.field2_ = "A-B-C-D-E-F";
    sMessage.field3_ = 11223344;
    sMessage.field4_ = 0.125;
    sMessage.field5_ = -7;
    return sMessage;
}

/**
 * @brief Fake loading archive used to invoke `serialize()` directly.
 *
 * Only the members used by `PersistenceQueueMessage::serialize()` are
 * provided.
 */
struct FakeLoadingArchive
{
    /// @brief Tells `serialize()` that this is a loading archive.
    using is_loading = std::true_type;

    /**
     * @brief Accepts serialized fields without modifying them.
     *
     * @tparam T Field type.
     * @param[in,out] aValue Field reference.
     *
     * @return `*this` for chaining.
     */
    template <typename T>
    FakeLoadingArchive& operator&([[maybe_unused]] T& aValue)
    {
        return *this;
    }
};

/**
 * @brief Serializer which always throws a user exception.
 */
class ThrowingSerializer
{
public:
    /**
     * @brief Throws on every serialization attempt.
     *
     * @param[in]     aValue      Ignored message.
     * @param[in]     aAlignment  Ignored alignment.
     * @param[in,out] aBufferSize Ignored size.
     *
     * @return Never returns.
     * @throws std::runtime_error Always.
     */
    std::unique_ptr<char[]> operator()(
        [[maybe_unused]] const PersistenceQueueMessage& aValue,
        [[maybe_unused]] const std::size_t aAlignment,
        [[maybe_unused]] std::size_t& aBufferSize)
    {
        throw std::runtime_error("test serializer failure");
    }
};

/**
 * @brief Deserializer which always throws a user exception.
 */
class ThrowingDeserializer
{
public:
    /**
     * @brief Throws on every deserialization attempt.
     *
     * @param[in]  aRawData     Ignored bytes.
     * @param[in]  aRawDataSize Ignored size.
     * @param[in]  aAlignment   Ignored alignment.
     * @param[out] aValue       Ignored output.
     *
     * @return Never returns.
     * @throws std::runtime_error Always.
     */
    bool operator()([[maybe_unused]] const void* aRawData,
                    [[maybe_unused]] const std::size_t aRawDataSize,
                    [[maybe_unused]] const std::size_t aAlignment,
                    [[maybe_unused]] PersistenceQueueMessage& aValue)
    {
        throw std::runtime_error("test deserializer failure");
    }
};

/**
 * @brief Serializer which reports a size larger than the configured limit.
 */
class OversizeSerializer
{
public:
    /**
     * @brief Returns a small buffer but reports an oversized length.
     *
     * @param[in]     aValue      Ignored message.
     * @param[in]     aAlignment  Ignored alignment.
     * @param[in,out] aBufferSize Set beyond the test queue limit.
     *
     * @return Allocated one-byte buffer.
     */
    std::unique_ptr<char[]> operator()(
        [[maybe_unused]] const PersistenceQueueMessage& aValue,
        [[maybe_unused]] const std::size_t aAlignment,
        std::size_t& aBufferSize)
    {
        aBufferSize = 65;
        return std::unique_ptr<char[]>(new char[1]);
    }
};

/// @brief Queue type with a throwing serializer.
using ThrowingSerializerQueue_t = PersistentQueue<PersistenceQueueMessage,
                                                 ThrowingSerializer,
                                                 PersistenceQueueMessageDeserializer,
                                                 FeatureMaxRawDataSize,
                                                 FeatureAlignment>;

/// @brief Queue type with a throwing deserializer.
using ThrowingDeserializerQueue_t = PersistentQueue<PersistenceQueueMessage,
                                                   PersistenceQueueMessageSerializer,
                                                   ThrowingDeserializer,
                                                   FeatureMaxRawDataSize,
                                                   FeatureAlignment>;

/// @brief Queue type with a 64-byte limit and an oversize serializer.
using OversizeSerializerQueue_t = PersistentQueue<PersistenceQueueMessage,
                                                 OversizeSerializer,
                                                 PersistenceQueueMessageDeserializer,
                                                 64,
                                                 FeatureAlignment>;

/// @brief Queue type with a 1024-byte read limit.
using SmallReadQueue_t = PersistentQueue<PersistenceQueueMessage,
                                         PersistenceQueueMessageSerializer,
                                         PersistenceQueueMessageDeserializer,
                                         1024,
                                         FeatureAlignment>;
} // namespace

// ======================================================================
BOOST_AUTO_TEST_SUITE(BaseUtils_test_suite);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    //
    // `alignStream()` pads to a multiple of the alignment without changing an
    // already aligned stream
    //
    std::stringstream sStream;
    utils::alignStream(sStream, 1);
    BOOST_REQUIRE_EQUAL(sStream.str().size(), 0);

    utils::alignStream(sStream, 16);
    BOOST_REQUIRE_EQUAL(sStream.str().size(), 0);

    sStream.put('A');
    utils::alignStream(sStream, 16);
    BOOST_REQUIRE_EQUAL(sStream.str().size(), 16);
    BOOST_REQUIRE_EQUAL(sStream.str().at(0), 'A');
    for (std::size_t sIdx = 1; sIdx < 16; ++sIdx) {
        BOOST_REQUIRE_EQUAL(sStream.str().at(sIdx), '\0');
    }

    sStream.put('B');
    utils::alignStream(sStream, 16);
    BOOST_REQUIRE_EQUAL(sStream.str().size(), 32);
    BOOST_REQUIRE_EQUAL(sStream.str().at(16), 'B');
    for (std::size_t sIdx = 17; sIdx < 32; ++sIdx) {
        BOOST_REQUIRE_EQUAL(sStream.str().at(sIdx), '\0');
    }
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    //
    // Zero alignment is rejected instead of dividing by zero
    //
    std::stringstream sStream;
    BOOST_REQUIRE_THROW(utils::alignStream(sStream, 0), std::invalid_argument);
}

BOOST_AUTO_TEST_SUITE_END();
// ======================================================================

// ======================================================================
BOOST_AUTO_TEST_SUITE(AES_CTR_Internal_test_suite);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    //
    // Big-endian helpers use explicit byte operations and round-trip all bit
    // patterns, independent of host endianness/alignment
    //
    unsigned char sBuffer64[8] = {};
    ROCKSDB_NAMESPACE::aes_ctr_detail::WriteBigEndian64(
        0x0123456789ABCDEFULL,
        sBuffer64);
    const unsigned char sExpected64[8] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    };
    BOOST_REQUIRE(std::memcmp(sBuffer64, sExpected64, sizeof(sExpected64)) == 0);
    BOOST_REQUIRE_EQUAL(
        ROCKSDB_NAMESPACE::aes_ctr_detail::ReadBigEndian64(sBuffer64),
        0x0123456789ABCDEFULL);

    ROCKSDB_NAMESPACE::aes_ctr_detail::WriteBigEndian64(
        std::numeric_limits<std::uint64_t>::max(),
        sBuffer64);
    BOOST_REQUIRE(std::all_of(sBuffer64,
                              sBuffer64 + sizeof(sBuffer64),
                              [](const unsigned char aByte) { return aByte == 0xFF; }));

    char sBuffer32[4] = {};
    ROCKSDB_NAMESPACE::aes_ctr_detail::WriteBigEndian32(0x89ABCDEFu, sBuffer32);
    const unsigned char sExpected32[4] = { 0x89, 0xAB, 0xCD, 0xEF };
    BOOST_REQUIRE(std::memcmp(sBuffer32, sExpected32, sizeof(sExpected32)) == 0);
    BOOST_REQUIRE_EQUAL(
        ROCKSDB_NAMESPACE::aes_ctr_detail::ReadBigEndian32(sBuffer32),
        0x89ABCDEFu);
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    //
    // DecodeCounter/EncodeCounter and AddBlocks cover simple addition, low-half
    // carry, high-half overflow and the documented modulo-2^128 wrap
    //
    const unsigned char sIVBytes[16] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18
    };
    const auto sCounter = ROCKSDB_NAMESPACE::aes_ctr_detail::DecodeCounter(sIVBytes);
    BOOST_REQUIRE_EQUAL(sCounter.high, 0x0102030405060708ULL);
    BOOST_REQUIRE_EQUAL(sCounter.low, 0x1112131415161718ULL);

    unsigned char sEncoded[16] = {};
    ROCKSDB_NAMESPACE::aes_ctr_detail::EncodeCounter(sCounter, sEncoded);
    BOOST_REQUIRE(std::memcmp(sIVBytes, sEncoded, sizeof(sIVBytes)) == 0);

    using Counter = ROCKSDB_NAMESPACE::aes_ctr_detail::Counter128;
    const auto sSimple = ROCKSDB_NAMESPACE::aes_ctr_detail::AddBlocks(
        Counter{ .high = 3, .low = 10 },
        5);
    BOOST_REQUIRE_EQUAL(sSimple.high, 3);
    BOOST_REQUIRE_EQUAL(sSimple.low, 15);

    const auto sCarry = ROCKSDB_NAMESPACE::aes_ctr_detail::AddBlocks(
        Counter{ .high = 3, .low = std::numeric_limits<std::uint64_t>::max() },
        1);
    BOOST_REQUIRE_EQUAL(sCarry.high, 4);
    BOOST_REQUIRE_EQUAL(sCarry.low, 0);

    const auto sMultiCarry = ROCKSDB_NAMESPACE::aes_ctr_detail::AddBlocks(
        Counter{ .high = 3, .low = std::numeric_limits<std::uint64_t>::max() - 2 },
        5);
    BOOST_REQUIRE_EQUAL(sMultiCarry.high, 4);
    BOOST_REQUIRE_EQUAL(sMultiCarry.low, 2);

    const auto sWrap = ROCKSDB_NAMESPACE::aes_ctr_detail::AddBlocks(
        Counter{ .high = std::numeric_limits<std::uint64_t>::max(),
                 .low = std::numeric_limits<std::uint64_t>::max() },
        1);
    BOOST_REQUIRE_EQUAL(sWrap.high, 0);
    BOOST_REQUIRE_EQUAL(sWrap.low, 0);

    const auto sZeroAdd = ROCKSDB_NAMESPACE::aes_ctr_detail::AddBlocks(
        Counter{ .high = 7, .low = 9 },
        0);
    BOOST_REQUIRE_EQUAL(sZeroAdd.high, 7);
    BOOST_REQUIRE_EQUAL(sZeroAdd.low, 9);
}

BOOST_AUTO_TEST_CASE(test_case_003)
{
    //
    // Stream encryption across a 64-bit low-half carry and a 128-bit counter
    // wrap must match OpenSSL's sequential CTR keystream, including random
    // access to the block after the carry
    //
    const ROCKSDB_NAMESPACE::AESBlob sKey(FeatureKey128);
    std::vector<unsigned char> sPlain(64);
    for (std::size_t sIdx = 0; sIdx < sPlain.size(); ++sIdx) {
        sPlain[sIdx] = static_cast<unsigned char>((sIdx * 37u + 11u) & 0xFFu);
    }

    auto DoOpenSSLEncrypt = [&sKey](const unsigned char aIV[16],
                                    const unsigned char* aInput,
                                    std::size_t aSize) {
        EVP_CIPHER_CTX* sCtx = EVP_CIPHER_CTX_new();
        BOOST_REQUIRE(sCtx != nullptr);
        std::vector<unsigned char> sOutput(aSize + EVP_MAX_BLOCK_LENGTH, 0);
        int sOutLen = 0;
        int sFinalLen = 0;
        BOOST_REQUIRE(EVP_EncryptInit_ex(
                          sCtx,
                          EVP_aes_128_ctr(),
                          nullptr,
                          sKey.getBlob().data(),
                          aIV) == 1);
        BOOST_REQUIRE(EVP_CIPHER_CTX_set_padding(sCtx, 0) == 1);
        BOOST_REQUIRE(EVP_EncryptUpdate(sCtx,
                                        sOutput.data(),
                                        &sOutLen,
                                        aInput,
                                        static_cast<int>(aSize)) == 1);
        BOOST_REQUIRE(EVP_EncryptFinal_ex(sCtx,
                                          sOutput.data() + sOutLen,
                                          &sFinalLen) == 1);
        EVP_CIPHER_CTX_free(sCtx);
        sOutput.resize(static_cast<std::size_t>(sOutLen + sFinalLen));
        return sOutput;
    };

    //
    // Low 64-bit half carries into the high half: IV = {5, UINT64_MAX}
    //
    unsigned char sCarryIV[16] = {};
    sCarryIV[7] = 5;
    std::memset(sCarryIV + 8, 0xFF, 8);

    const auto sOpenSSLCarry = DoOpenSSLEncrypt(sCarryIV,
                                                sPlain.data(),
                                                sPlain.size());
    std::vector<unsigned char> sOpenSSLCarryData = sPlain;
    {
        const ROCKSDB_NAMESPACE::AESBlob sIV(reinterpret_cast<const unsigned char*>(
                                                 sCarryIV),
                                             sizeof(sCarryIV));
        ROCKSDB_NAMESPACE::AES_CTR_CipherStream sStream(sKey, sIV);
        BOOST_REQUIRE(sStream.Encrypt(0,
                                      reinterpret_cast<char*>(sOpenSSLCarryData.data()),
                                      sOpenSSLCarryData.size()).ok());
        BOOST_REQUIRE(sOpenSSLCarryData == sOpenSSLCarry);

        //
        // Random access starting at block 1 must use the carried counter
        //
        const unsigned char sWrappedIV[16] = {
            0, 0, 0, 0, 0, 0, 0, 6,
            0, 0, 0, 0, 0, 0, 0, 0
        };
        const auto sOpenSSLTail = DoOpenSSLEncrypt(sWrappedIV,
                                                   sPlain.data() + 16,
                                                   sPlain.size() - 16);
        std::vector<unsigned char> sTail = sPlain;
        BOOST_REQUIRE(sStream.Encrypt(16,
                                      reinterpret_cast<char*>(sTail.data() + 16),
                                      sTail.size() - 16).ok());
        BOOST_REQUIRE(std::equal(sOpenSSLTail.begin(),
                                 sOpenSSLTail.end(),
                                 sOpenSSLCarryData.begin() + 16));
        BOOST_REQUIRE(std::equal(sOpenSSLTail.begin(),
                                 sOpenSSLTail.end(),
                                 sTail.begin() + 16));
    }

    //
    // Full 128-bit wrap: IV = {UINT64_MAX, UINT64_MAX}
    //
    unsigned char sWrapIV[16];
    std::memset(sWrapIV, 0xFF, sizeof(sWrapIV));
    const auto sOpenSSLWrap = DoOpenSSLEncrypt(sWrapIV,
                                               sPlain.data(),
                                               sPlain.size());
    std::vector<unsigned char> sWrapData = sPlain;
    {
        const ROCKSDB_NAMESPACE::AESBlob sIV(reinterpret_cast<const unsigned char*>(
                                                 sWrapIV),
                                             sizeof(sWrapIV));
        ROCKSDB_NAMESPACE::AES_CTR_CipherStream sStream(sKey, sIV);
        BOOST_REQUIRE(sStream.Encrypt(0,
                                      reinterpret_cast<char*>(sWrapData.data()),
                                      sWrapData.size()).ok());
        BOOST_REQUIRE(sWrapData == sOpenSSLWrap);

        const unsigned char sZeroIV[16] = {};
        const auto sOpenSSLTail = DoOpenSSLEncrypt(sZeroIV,
                                                   sPlain.data() + 16,
                                                   sPlain.size() - 16);
        std::vector<unsigned char> sTail = sPlain;
        BOOST_REQUIRE(sStream.Encrypt(16,
                                      reinterpret_cast<char*>(sTail.data() + 16),
                                      sTail.size() - 16).ok());
        BOOST_REQUIRE(std::equal(sOpenSSLTail.begin(),
                                 sOpenSSLTail.end(),
                                 sTail.begin() + 16));
    }
}

BOOST_AUTO_TEST_CASE(test_case_004)
{
    //
    // Invalid arguments are reported as `Status`, never as exceptions
    //
    using ROCKSDB_NAMESPACE::aes_ctr_detail::Cipher;
    using ROCKSDB_NAMESPACE::aes_ctr_detail::CipherDirection;
    using ROCKSDB_NAMESPACE::aes_ctr_detail::Counter128;

    const ROCKSDB_NAMESPACE::AESBlob sKey(FeatureKey128);
    const Counter128 sCounter{};
    unsigned char sData = 0;

    BOOST_REQUIRE(Cipher(sKey,
                         sCounter,
                         0,
                         nullptr,
                         0,
                         CipherDirection::Encrypt).ok());
    BOOST_REQUIRE(Cipher(sKey,
                         sCounter,
                         0,
                         nullptr,
                         1,
                         CipherDirection::Encrypt).IsInvalidArgument());
    BOOST_REQUIRE(Cipher(sKey,
                         sCounter,
                         0,
                         &sData,
                         1,
                         CipherDirection::Decrypt).ok());

    ROCKSDB_NAMESPACE::AESBlob sBadKey;
    sBadKey.setLength(12);
    BOOST_REQUIRE(Cipher(sBadKey,
                         sCounter,
                         0,
                         &sData,
                         1,
                         CipherDirection::Encrypt).IsInvalidArgument());
}

BOOST_AUTO_TEST_SUITE_END();
// ======================================================================

// ======================================================================
BOOST_AUTO_TEST_SUITE(Encryption_Provider_Options_test_suite);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    //
    // Default options: 4096-byte authenticated prefix with the AES-CTR cipher
    //
    ROCKSDB_NAMESPACE::AES_EncryptionProviderOptions sDefaults;
    BOOST_REQUIRE_EQUAL(sDefaults.prefixLength, 4096);
    BOOST_REQUIRE_EQUAL(sDefaults.keyId.has_value(), false);
    BOOST_REQUIRE_EQUAL(sDefaults.authenticate, true);
    BOOST_REQUIRE(sDefaults.cipher ==
                  ROCKSDB_NAMESPACE::AES_EncryptionCipher::AES_CTR);

    const ROCKSDB_NAMESPACE::AESBlob sKey(FeatureKey128);
    auto sProviderResult = ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
        sKey,
        sDefaults);
    BOOST_REQUIRE(sProviderResult.has_value());
    const auto& sProvider = *sProviderResult;
    BOOST_REQUIRE_EQUAL(sProvider->GetPrefixLength(), 4096);

    std::vector<char> sHeader(4096, 0);
    BOOST_REQUIRE(sProvider->CreateNewPrefix("feature_header",
                                             sHeader.data(),
                                             1024).IsCorruption());
    BOOST_REQUIRE(sProvider->CreateNewPrefix("feature_header",
                                             sHeader.data(),
                                             sHeader.size()).ok());
    BOOST_REQUIRE(std::memcmp(sHeader.data(), "Encrypted", 9) == 0);
    BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sHeader[9]), 2);
    BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sHeader[10]), 1);

    ROCKSDB_NAMESPACE::Slice sPrefix(sHeader.data(), sHeader.size());
    ROCKSDB_NAMESPACE::BlockAccessCipherStreamPtr_t sStream;
    BOOST_REQUIRE(sProvider->CreateCipherStream("feature_header",
                                                ROCKSDB_NAMESPACE::EnvOptions(),
                                                sPrefix,
                                                &sStream).ok());
    BOOST_REQUIRE(sStream != nullptr);
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    //
    // The factory validates key length, cipher selection and minimum prefix
    // length without throwing
    //
    const ROCKSDB_NAMESPACE::AESBlob sKey(FeatureKey128);

    ROCKSDB_NAMESPACE::AESBlob sBadKey;
    sBadKey.setLength(12);
    const auto sBadKeyResult = ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
        sBadKey);
    BOOST_REQUIRE(sBadKeyResult.has_value() == false);
    BOOST_REQUIRE(sBadKeyResult.error().find("key") != std::string::npos);

    ROCKSDB_NAMESPACE::AES_EncryptionProviderOptions sBadCipherOptions;
    sBadCipherOptions.cipher =
        static_cast<ROCKSDB_NAMESPACE::AES_EncryptionCipher>(7);
    const auto sBadCipherResult = ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
        sKey,
        sBadCipherOptions);
    BOOST_REQUIRE(sBadCipherResult.has_value() == false);
    BOOST_REQUIRE(sBadCipherResult.error().find("cipher") != std::string::npos);

    //
    // Authenticated AES-128 minimum prefix is 50 + 16 + 32 = 98 bytes
    //
    ROCKSDB_NAMESPACE::AES_EncryptionProviderOptions sAuthOptions;
    sAuthOptions.prefixLength = 97;
    auto sTooSmall = ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
        sKey,
        sAuthOptions);
    BOOST_REQUIRE(sTooSmall.has_value() == false);
    BOOST_REQUIRE(sTooSmall.error().find("Prefix length") != std::string::npos);

    sAuthOptions.prefixLength = 98;
    BOOST_REQUIRE(ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
                      sKey,
                      sAuthOptions).has_value());

    //
    // Unauthenticated AES-128 minimum prefix is 50 + 16 = 66 bytes
    //
    ROCKSDB_NAMESPACE::AES_EncryptionProviderOptions sNoAuthOptions;
    sNoAuthOptions.authenticate = false;
    sNoAuthOptions.prefixLength = 65;
    auto sNoAuthTooSmall = ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
        sKey,
        sNoAuthOptions);
    BOOST_REQUIRE(sNoAuthTooSmall.has_value() == false);
    BOOST_REQUIRE(sNoAuthTooSmall.error().find("Prefix length") != std::string::npos);

    sNoAuthOptions.prefixLength = 66;
    BOOST_REQUIRE(ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
                      sKey,
                      sNoAuthOptions).has_value());

    //
    // AES-192 authenticated minimum prefix is 50 + 24 + 32 = 106 bytes
    //
    ROCKSDB_NAMESPACE::AES_EncryptionProviderOptions sKey192Options;
    sKey192Options.prefixLength = 105;
    auto sKey192TooSmall = ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
        ROCKSDB_NAMESPACE::AESBlob(FeatureKey192),
        sKey192Options);
    BOOST_REQUIRE(sKey192TooSmall.has_value() == false);
    sKey192Options.prefixLength = 106;
    BOOST_REQUIRE(ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
                      ROCKSDB_NAMESPACE::AESBlob(FeatureKey192),
                      sKey192Options).has_value());
}

BOOST_AUTO_TEST_CASE(test_case_003)
{
    //
    // Authentication can be disabled and configured prefix lengths are honored;
    // authenticated and unauthenticated providers reject each other's headers
    //
    const ROCKSDB_NAMESPACE::AESBlob sKey(FeatureKey128);

    ROCKSDB_NAMESPACE::AES_EncryptionProviderOptions sNoAuthOptions;
    sNoAuthOptions.authenticate = false;
    sNoAuthOptions.prefixLength = 128;
    auto sNoAuthProviderResult =
        ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
            sKey,
            sNoAuthOptions);
    BOOST_REQUIRE(sNoAuthProviderResult.has_value());
    const auto& sNoAuthProvider = *sNoAuthProviderResult;
    BOOST_REQUIRE_EQUAL(sNoAuthProvider->GetPrefixLength(), 128);

    std::vector<char> sNoAuthHeader(128, 0x5A);
    BOOST_REQUIRE(sNoAuthProvider->CreateNewPrefix("feature_noauth",
                                                   sNoAuthHeader.data(),
                                                   sNoAuthHeader.size()).ok());
    BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sNoAuthHeader[10]), 0);

    ROCKSDB_NAMESPACE::Slice sNoAuthPrefix(sNoAuthHeader.data(),
                                           sNoAuthHeader.size());
    ROCKSDB_NAMESPACE::BlockAccessCipherStreamPtr_t sStream;
    BOOST_REQUIRE(sNoAuthProvider->CreateCipherStream(
                      "feature_noauth",
                      ROCKSDB_NAMESPACE::EnvOptions(),
                      sNoAuthPrefix,
                      &sStream).ok());
    BOOST_REQUIRE(sStream != nullptr);

    //
    // The reverse direction is also rejected (flags must match exactly) for
    // headers of the same configured prefix length
    //
    ROCKSDB_NAMESPACE::AES_EncryptionProviderOptions sAuth128Options;
    sAuth128Options.prefixLength = 128;
    auto sAuth128ProviderResult =
        ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
            sKey,
            sAuth128Options);
    BOOST_REQUIRE(sAuth128ProviderResult.has_value());
    const auto& sAuth128Provider = *sAuth128ProviderResult;

    std::vector<char> sAuthHeader(128, 0);
    BOOST_REQUIRE(sAuth128Provider->CreateNewPrefix("feature_auth",
                                                    sAuthHeader.data(),
                                                    sAuthHeader.size()).ok());
    BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sAuthHeader[10]), 1);

    ROCKSDB_NAMESPACE::Slice sAuthPrefix(sAuthHeader.data(),
                                         sAuthHeader.size());
    ROCKSDB_NAMESPACE::BlockAccessCipherStreamPtr_t sRejectedAuthStream;
    BOOST_REQUIRE(sNoAuthProvider->CreateCipherStream(
                      "feature_auth_as_noauth",
                      ROCKSDB_NAMESPACE::EnvOptions(),
                      sAuthPrefix,
                      &sRejectedAuthStream).IsCorruption());
    BOOST_REQUIRE(sAuth128Provider->CreateCipherStream(
                      "feature_noauth_as_auth",
                      ROCKSDB_NAMESPACE::EnvOptions(),
                      sNoAuthPrefix,
                      &sRejectedAuthStream).IsCorruption());

    //
    // The default authenticated provider also rejects an unauthenticated
    // header (downgrade protection with the default 4096-byte prefix)
    //
    auto sAuthProviderResult =
        ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(sKey);
    BOOST_REQUIRE(sAuthProviderResult.has_value());
    const auto& sAuthProvider = *sAuthProviderResult;
    ROCKSDB_NAMESPACE::BlockAccessCipherStreamPtr_t sRejectedDefaultStream;
    BOOST_REQUIRE(sAuthProvider->CreateCipherStream(
                      "feature_downgrade",
                      ROCKSDB_NAMESPACE::EnvOptions(),
                      sNoAuthPrefix,
                      &sRejectedDefaultStream).IsCorruption());
}

BOOST_AUTO_TEST_CASE(test_case_004)
{
    //
    // Explicit master key id is stored big-endian and verified on reopen;
    // custom prefix HMAC location is `prefixLength - 32`
    //
    const ROCKSDB_NAMESPACE::AESBlob sKey(FeatureKey128);

    ROCKSDB_NAMESPACE::AES_EncryptionProviderOptions sOptions;
    sOptions.prefixLength = 256;
    sOptions.keyId = 0x11223344u;

    auto sProviderResult = ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
        sKey,
        sOptions);
    BOOST_REQUIRE(sProviderResult.has_value());
    const auto& sProvider = *sProviderResult;

    std::vector<char> sHeader(256, 0);
    BOOST_REQUIRE(sProvider->CreateNewPrefix("feature_keyid",
                                             sHeader.data(),
                                             sHeader.size()).ok());
    const unsigned char sExpectedKeyId[4] = { 0x11, 0x22, 0x33, 0x44 };
    BOOST_REQUIRE(std::memcmp(sHeader.data() + 11, sExpectedKeyId, 4) == 0);

    ROCKSDB_NAMESPACE::Slice sPrefix(sHeader.data(), sHeader.size());
    ROCKSDB_NAMESPACE::BlockAccessCipherStreamPtr_t sStream;
    BOOST_REQUIRE(sProvider->CreateCipherStream("feature_keyid",
                                                ROCKSDB_NAMESPACE::EnvOptions(),
                                                sPrefix,
                                                &sStream).ok());

    //
    // The HMAC covers the whole header bytes [0, prefixLength - 32)
    //
    std::vector<char> sTamperedPadding = sHeader;
    sTamperedPadding[200] ^= 0x01;
    ROCKSDB_NAMESPACE::Slice sTamperedPaddingPrefix(sTamperedPadding.data(),
                                                    sTamperedPadding.size());
    BOOST_REQUIRE(sProvider->CreateCipherStream("feature_padding",
                                                ROCKSDB_NAMESPACE::EnvOptions(),
                                                sTamperedPaddingPrefix,
                                                &sStream).IsCorruption());

    std::vector<char> sTamperedHmac = sHeader;
    sTamperedHmac[256 - 32] ^= 0x01;
    ROCKSDB_NAMESPACE::Slice sTamperedHmacPrefix(sTamperedHmac.data(),
                                                 sTamperedHmac.size());
    BOOST_REQUIRE(sProvider->CreateCipherStream("feature_hmac",
                                                ROCKSDB_NAMESPACE::EnvOptions(),
                                                sTamperedHmacPrefix,
                                                &sStream).IsCorruption());

    //
    // A different key id (derived by default or explicitly different) cannot
    // open the header
    //
    auto sDefaultProvider =
        ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(sKey);
    BOOST_REQUIRE(sDefaultProvider.has_value());
    ROCKSDB_NAMESPACE::AES_EncryptionProviderOptions sWrongIdOptions = sOptions;
    sWrongIdOptions.keyId = 0x11223345u;
    auto sWrongIdProvider =
        ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
            sKey,
            sWrongIdOptions);
    BOOST_REQUIRE(sWrongIdProvider.has_value());

    for (const auto& sOther: { *sDefaultProvider, *sWrongIdProvider }) {
        ROCKSDB_NAMESPACE::BlockAccessCipherStreamPtr_t sOtherStream;
        BOOST_REQUIRE(sOther->CreateCipherStream(
                          "feature_wrong_id",
                          ROCKSDB_NAMESPACE::EnvOptions(),
                          sPrefix,
                          &sOtherStream).IsCorruption());
    }
}

BOOST_AUTO_TEST_CASE(test_case_005)
{
    //
    // PersistentQueue integrates provider options: custom prefix and disabled
    // authentication persist across reopen, mismatched options fail, and
    // unsupported ciphers/prefixes fail before creating a database
    //
    RemoveFeaturePath(FeatureFileOptions);
    const ROCKSDB_NAMESPACE::AESBlob sKey(FeatureKey128);

    PersistentQueueOptions sOptions;
    sOptions.encryption.prefixLength = 128;
    sOptions.encryption.authenticate = false;

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileOptions, sKey, sOptions);
        BOOST_REQUIRE(sQueue.has_value());
        BOOST_REQUIRE((*sQueue).enqueue(MakeFeatureMessage()));
        BOOST_REQUIRE((*sQueue).flush());
    }

    bool sFoundLog = false;
    for (const auto& sEntry: std::filesystem::directory_iterator(FeatureFileOptions)) {
        if (!sEntry.is_regular_file() ||
            sEntry.path().extension() != ".log") {
            continue;
        }
        std::string sPrefix(128, '\0');
        std::ifstream sInput(sEntry.path(), std::ios::binary);
        sInput.read(sPrefix.data(), static_cast<std::streamsize>(sPrefix.size()));
        BOOST_REQUIRE_EQUAL(static_cast<std::size_t>(sInput.gcount()), 128);
        BOOST_REQUIRE(std::memcmp(sPrefix.data(), "Encrypted", 9) == 0);
        BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sPrefix[9]), 2);
        BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sPrefix[10]), 0);
        sFoundLog = true;
    }
    BOOST_REQUIRE(sFoundLog);

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileOptions, sKey, sOptions);
        BOOST_REQUIRE(sQueue.has_value());
        PersistenceQueueMessage sValue;
        BOOST_REQUIRE((*sQueue).fetch(sValue) ==
                      FeatureQueue_t::FetchResult::Ok);
        BOOST_REQUIRE_EQUAL(sValue.field1_, "feature-message");
    }

    {
        PersistentQueueOptions sWrongAuth = sOptions;
        sWrongAuth.encryption.authenticate = true;
        auto sWrongAuthQueue = FeatureQueue_t::create(FeatureFileOptions,
                                                      sKey,
                                                      sWrongAuth);
        BOOST_REQUIRE(sWrongAuthQueue.has_value() == false);
    }

    //
    // A queue created with the default 4096-byte authenticated prefix cannot
    // be reopened with the shorter unauthenticated prefix
    //
    RemoveFeaturePath(FeatureFileOptions);
    {
        auto sQueue = FeatureQueue_t::create(FeatureFileOptions, sKey);
        BOOST_REQUIRE(sQueue.has_value());
        BOOST_REQUIRE((*sQueue).enqueue(MakeFeatureMessage()));
    }
    {
        auto sQueue = FeatureQueue_t::create(FeatureFileOptions, sKey, sOptions);
        BOOST_REQUIRE(sQueue.has_value() == false);
    }

    RemoveFeaturePath(FeatureFileOptions);
    {
        PersistentQueueOptions sBadCipherOptions;
        sBadCipherOptions.encryption.cipher =
            static_cast<ROCKSDB_NAMESPACE::AES_EncryptionCipher>(9);
        const auto sResult = FeatureQueue_t::create(FeatureFileOptions,
                                                     sKey,
                                                     sBadCipherOptions);
        BOOST_REQUIRE(sResult.has_value() == false);
        BOOST_REQUIRE(sResult.error().find("cipher") != std::string::npos);
        BOOST_REQUIRE(std::filesystem::exists(FeatureFileOptions) == false);
    }

    {
        PersistentQueueOptions sSmallPrefix;
        sSmallPrefix.encryption.prefixLength = 10;
        const auto sResult = FeatureQueue_t::create(FeatureFileOptions,
                                                     sKey,
                                                     sSmallPrefix);
        BOOST_REQUIRE(sResult.has_value() == false);
        BOOST_REQUIRE(sResult.error().find("Prefix length") != std::string::npos);
        BOOST_REQUIRE(std::filesystem::exists(FeatureFileOptions) == false);
    }

    RemoveFeaturePath(FeatureFileOptions);
}

BOOST_AUTO_TEST_CASE(test_case_006)
{
    //
    // The encrypted environment is owned by the queue and outlives the
    // database; close() is idempotent, releases the database before the
    // environment, rejects later operations, and repeated close/reopen cycles
    // preserve data with the configured provider options
    //
    RemoveFeaturePath(FeatureFileOptions);
    const ROCKSDB_NAMESPACE::AESBlob sKey(FeatureKey128);

    PersistentQueueOptions sOptions;
    sOptions.encryption.prefixLength = 128;
    sOptions.encryption.keyId = 0x01020304u;

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileOptions,
                                             sKey,
                                             sOptions);
        BOOST_REQUIRE(sQueue.has_value());
        BOOST_REQUIRE((*sQueue).enqueue(MakeFeatureMessage()));
        BOOST_REQUIRE((*sQueue).flush());

        BOOST_REQUIRE((*sQueue).close() == true);
        BOOST_REQUIRE((*sQueue).close() == true);

        BOOST_REQUIRE((*sQueue).enqueue(MakeFeatureMessage()) == false);
        BOOST_REQUIRE((*sQueue).flush() == true);
        PersistenceQueueMessage sValue;
        BOOST_REQUIRE((*sQueue).fetch(sValue) ==
                      FeatureQueue_t::FetchResult::Error);
        BOOST_REQUIRE_EQUAL((*sQueue).size(), 1);
    }

    for (int sCycle = 0; sCycle < 3; ++sCycle) {
        auto sQueue = FeatureQueue_t::create(FeatureFileOptions,
                                             sKey,
                                             sOptions);
        BOOST_REQUIRE(sQueue.has_value());
        BOOST_REQUIRE_EQUAL((*sQueue).size(), 1);

        PersistenceQueueMessage sValue;
        BOOST_REQUIRE((*sQueue).fetch(sValue) ==
                      FeatureQueue_t::FetchResult::Ok);
        BOOST_REQUIRE_EQUAL(sValue.field1_,
                            sCycle == 0
                                ? "feature-message"
                                : std::format("cycle-{}", sCycle - 1));
        BOOST_REQUIRE((*sQueue).pop());
        BOOST_REQUIRE((*sQueue).empty());

        PersistenceQueueMessage sNext;
        sNext.field1_ = std::format("cycle-{}", sCycle);
        BOOST_REQUIRE((*sQueue).enqueue(sNext));
        BOOST_REQUIRE((*sQueue).flush());
        BOOST_REQUIRE((*sQueue).close() == true);
    }

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileOptions,
                                             sKey,
                                             sOptions);
        BOOST_REQUIRE(sQueue.has_value());
        BOOST_REQUIRE_EQUAL((*sQueue).size(), 1);
        PersistenceQueueMessage sValue;
        BOOST_REQUIRE((*sQueue).fetch(sValue) ==
                      FeatureQueue_t::FetchResult::Ok);
        BOOST_REQUIRE_EQUAL(sValue.field1_, "cycle-2");
        BOOST_REQUIRE((*sQueue).pop());
    }

    RemoveFeaturePath(FeatureFileOptions);
}

BOOST_AUTO_TEST_CASE(test_case_007)
{
    //
    // The cipher is validated in plaintext mode too, while the remaining
    // encryption options are ignored for an empty key and do not affect the
    // database format
    //
    RemoveFeaturePath(FeatureFileOptions);
    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        PersistentQueueOptions sBadCipher;
        sBadCipher.encryption.cipher =
            static_cast<ROCKSDB_NAMESPACE::AES_EncryptionCipher>(-1);
        const auto sResult = FeatureQueue_t::create(FeatureFileOptions,
                                                     sEmptyKey,
                                                     sBadCipher);
        BOOST_REQUIRE(sResult.has_value() == false);
        BOOST_REQUIRE(sResult.error().find("cipher") != std::string::npos);
        BOOST_REQUIRE(std::filesystem::exists(FeatureFileOptions) == false);
    }

    {
        PersistentQueueOptions sIgnoredOptions;
        sIgnoredOptions.encryption.prefixLength = 128;
        sIgnoredOptions.encryption.authenticate = false;
        sIgnoredOptions.encryption.keyId = 7;
        auto sQueue = FeatureQueue_t::create(FeatureFileOptions,
                                             sEmptyKey,
                                             sIgnoredOptions);
        BOOST_REQUIRE(sQueue.has_value());
        BOOST_REQUIRE((*sQueue).enqueue(MakeFeatureMessage()));
        BOOST_REQUIRE((*sQueue).close() == true);
    }

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileOptions, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
        PersistenceQueueMessage sValue;
        BOOST_REQUIRE((*sQueue).fetch(sValue) ==
                      FeatureQueue_t::FetchResult::Ok);
        BOOST_REQUIRE_EQUAL(sValue.field1_, "feature-message");
        BOOST_REQUIRE((*sQueue).close() == true);
    }

    RemoveFeaturePath(FeatureFileOptions);
}

BOOST_AUTO_TEST_SUITE_END();
// ======================================================================

// ======================================================================
BOOST_AUTO_TEST_SUITE(PersistentQueue_PayloadVersion_test_suite);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    //
    // A fresh database stores the mandatory 4-byte big-endian payload version
    // atomically with the counters and reopens successfully
    //
    RemoveFeaturePath(FeatureFileVersion);
    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    PersistentQueueOptions sDefaultOptions;
    BOOST_REQUIRE_EQUAL(sDefaultOptions.payloadVersion, 1u);

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion,
                                             sEmptyKey,
                                             sDefaultOptions);
        BOOST_REQUIRE(sQueue.has_value());
        BOOST_REQUIRE((*sQueue).enqueue(MakeFeatureMessage()));
    }

    std::string sVersion;
    BOOST_REQUIRE(RawGetValue(FeatureFileVersion,
                              "meta:PAYLOAD_VERSION",
                              sVersion));
    BOOST_REQUIRE_EQUAL(sVersion.size(), 4);
    BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sVersion[0]), 0);
    BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sVersion[1]), 0);
    BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sVersion[2]), 0);
    BOOST_REQUIRE_EQUAL(static_cast<unsigned char>(sVersion[3]), 1);

    std::string sHead;
    std::string sTail;
    BOOST_REQUIRE(RawGetValue(FeatureFileVersion, "meta:HEAD", sHead));
    BOOST_REQUIRE(RawGetValue(FeatureFileVersion, "meta:TAIL", sTail));
    BOOST_REQUIRE_EQUAL(sHead.size(), 8);
    BOOST_REQUIRE_EQUAL(sTail.size(), 8);

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion,
                                             sEmptyKey,
                                             sDefaultOptions);
        BOOST_REQUIRE(sQueue.has_value());
        BOOST_REQUIRE_EQUAL((*sQueue).size(), 1);
        PersistenceQueueMessage sValue;
        BOOST_REQUIRE((*sQueue).fetch(sValue) ==
                      FeatureQueue_t::FetchResult::Ok);
        BOOST_REQUIRE_EQUAL(sValue.field1_, "feature-message");
    }

    RemoveFeaturePath(FeatureFileVersion);
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    //
    // Zero payload version is rejected before opening RocksDB, and a stored
    // version mismatch is rejected on reopen
    //
    RemoveFeaturePath(FeatureFileVersion);
    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    PersistentQueueOptions sZeroOptions;
    sZeroOptions.payloadVersion = 0;
    const auto sZeroResult = FeatureQueue_t::create(FeatureFileVersion,
                                                    sEmptyKey,
                                                    sZeroOptions);
    BOOST_REQUIRE(sZeroResult.has_value() == false);
    BOOST_REQUIRE(sZeroResult.error().find("payload version") != std::string::npos);
    BOOST_REQUIRE(std::filesystem::exists(FeatureFileVersion) == false);

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
    }

    PersistentQueueOptions sVersion2Options;
    sVersion2Options.payloadVersion = 2;
    const auto sMismatch = FeatureQueue_t::create(FeatureFileVersion,
                                                  sEmptyKey,
                                                  sVersion2Options);
    BOOST_REQUIRE(sMismatch.has_value() == false);
    BOOST_REQUIRE(sMismatch.error().find("payload version mismatch") !=
                  std::string::npos);

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
    }

    RemoveFeaturePath(FeatureFileVersion);
}

BOOST_AUTO_TEST_CASE(test_case_003)
{
    //
    // A missing `meta:PAYLOAD_VERSION` is always treated as corrupted or
    // incomplete metadata, never as a legacy/fresh database
    //
    RemoveFeaturePath(FeatureFileVersion);
    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
    }
    RawDeleteValue(FeatureFileVersion, "meta:PAYLOAD_VERSION");

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value() == false);
        BOOST_REQUIRE(sQueue.error().find("missing mandatory") !=
                      std::string::npos);
        BOOST_REQUIRE(sQueue.error().find("corrupted or incomplete") !=
                      std::string::npos);
    }

    RemoveFeaturePath(FeatureFileVersion);
    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
    }
    RawDeleteValue(FeatureFileVersion, "meta:PAYLOAD_VERSION");
    RawDeleteValue(FeatureFileVersion, "meta:HEAD");
    RawDeleteValue(FeatureFileVersion, "meta:TAIL");

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value() == false);
        BOOST_REQUIRE(sQueue.error().find("missing mandatory") !=
                      std::string::npos);
    }

    RemoveFeaturePath(FeatureFileVersion);
}

BOOST_AUTO_TEST_CASE(test_case_004)
{
    //
    // Stored zero version and malformed version sizes are rejected
    //
    RemoveFeaturePath(FeatureFileVersion);
    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
    }
    RawPutValue(FeatureFileVersion,
                "meta:PAYLOAD_VERSION",
                std::string(4, '\0'));
    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value() == false);
        BOOST_REQUIRE(sQueue.error().find("invalid stored payload version") !=
                      std::string::npos);
    }

    RawPutValue(FeatureFileVersion, "meta:PAYLOAD_VERSION", "\x01\x02\x03");
    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value() == false);
        BOOST_REQUIRE(sQueue.error().find("malformed") != std::string::npos);
        BOOST_REQUIRE(sQueue.error().find("meta:PAYLOAD_VERSION") !=
                      std::string::npos);
    }

    RemoveFeaturePath(FeatureFileVersion);
}

BOOST_AUTO_TEST_CASE(test_case_005)
{
    //
    // With a valid payload version, malformed or missing HEAD/TAIL counters
    // are rejected as corrupted/incomplete metadata
    //
    RemoveFeaturePath(FeatureFileVersion);
    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
    }

    RawPutValue(FeatureFileVersion, "meta:HEAD", "xx");
    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value() == false);
        BOOST_REQUIRE(sQueue.error().find("malformed") != std::string::npos);
        BOOST_REQUIRE(sQueue.error().find("meta:HEAD") != std::string::npos);
    }

    RawDeleteValue(FeatureFileVersion, "meta:HEAD");
    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value() == false);
        BOOST_REQUIRE(sQueue.error().find("missing queue counter") !=
                      std::string::npos);
    }

    RawPutValue(FeatureFileVersion, "meta:HEAD",
                std::string(8, '\0'));
    RawPutValue(FeatureFileVersion, "meta:TAIL", "short");
    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value() == false);
        BOOST_REQUIRE(sQueue.error().find("malformed") != std::string::npos);
        BOOST_REQUIRE(sQueue.error().find("meta:TAIL") != std::string::npos);
    }

    RawDeleteValue(FeatureFileVersion, "meta:TAIL");
    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value() == false);
        BOOST_REQUIRE(sQueue.error().find("missing queue counter") !=
                      std::string::npos);
    }

    RemoveFeaturePath(FeatureFileVersion);
}

BOOST_AUTO_TEST_CASE(test_case_006)
{
    //
    // Counter values are validated on reopen: zero counters and HEAD > TAIL
    // are rejected as corruption, and an exhausted TAIL counter refuses new
    // elements instead of wrapping around
    //
    RemoveFeaturePath(FeatureFileVersion);
    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
    }

    RawPutValue(FeatureFileVersion, "meta:HEAD", EncodeCounter(5));
    RawPutValue(FeatureFileVersion, "meta:TAIL", EncodeCounter(3));
    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value() == false);
        BOOST_REQUIRE(sQueue.error().find("HEAD exceeds TAIL") !=
                      std::string::npos);
    }

    RawPutValue(FeatureFileVersion, "meta:HEAD", EncodeCounter(0));
    RawPutValue(FeatureFileVersion, "meta:TAIL", EncodeCounter(0));
    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value() == false);
        BOOST_REQUIRE(sQueue.error().find("must be positive") !=
                      std::string::npos);
    }

    RawPutValue(FeatureFileVersion, "meta:HEAD", EncodeCounter(0));
    RawPutValue(FeatureFileVersion, "meta:TAIL", EncodeCounter(1));
    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value() == false);
        BOOST_REQUIRE(sQueue.error().find("must be positive") !=
                      std::string::npos);
    }

    RawPutValue(FeatureFileVersion,
                "meta:HEAD",
                EncodeCounter(1));
    RawPutValue(FeatureFileVersion,
                "meta:TAIL",
                EncodeCounter(std::numeric_limits<std::uint64_t>::max()));
    {
        auto sQueue = FeatureQueue_t::create(FeatureFileVersion, sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
        BOOST_REQUIRE((*sQueue).enqueue(MakeFeatureMessage()) == false);
        BOOST_REQUIRE_EQUAL((*sQueue).size(),
                            std::numeric_limits<std::uint64_t>::max() - 1);
    }

    RemoveFeaturePath(FeatureFileVersion);
}

BOOST_AUTO_TEST_SUITE_END();
// ======================================================================

// ======================================================================
BOOST_AUTO_TEST_SUITE(PersistenceQueueMessage_Serialization_test_suite);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    //
    // Serializer/deserializer round-trip and alignment behavior
    //
    PersistenceQueueMessageSerializer sSerializer;
    PersistenceQueueMessageDeserializer sDeserializer;
    const PersistenceQueueMessage sMessage = MakeFeatureMessage();

    std::size_t sBufferSize = 1024;
    std::unique_ptr<char[]> sBuffer = sSerializer(sMessage, 16, sBufferSize);
    BOOST_REQUIRE(sBuffer != nullptr);
    BOOST_REQUIRE(sBufferSize > 0);
    BOOST_REQUIRE_EQUAL(sBufferSize % 16, 0);

    PersistenceQueueMessage sResult;
    BOOST_REQUIRE(sDeserializer(sBuffer.get(),
                                sBufferSize,
                                16,
                                sResult));
    BOOST_REQUIRE_EQUAL(sResult.field1_, sMessage.field1_);
    BOOST_REQUIRE_EQUAL(sResult.field2_, sMessage.field2_);
    BOOST_REQUIRE_EQUAL(sResult.field3_, sMessage.field3_);
    BOOST_REQUIRE_EQUAL(sResult.field4_, sMessage.field4_);
    BOOST_REQUIRE_EQUAL(sResult.field5_, sMessage.field5_);

    //
    // Zero alignment, null/empty/un-aligned buffers and malformed archives
    // are rejected without throwing
    //
    std::size_t sZeroAlignSize = 1024;
    BOOST_REQUIRE(sSerializer(sMessage, 0, sZeroAlignSize) == nullptr);
    BOOST_REQUIRE(sDeserializer(sBuffer.get(), sBufferSize, 0, sResult) == false);
    BOOST_REQUIRE(sDeserializer(nullptr, sBufferSize, 16, sResult) == false);
    BOOST_REQUIRE(sDeserializer(sBuffer.get(), 0, 16, sResult) == false);
    BOOST_REQUIRE(sDeserializer(sBuffer.get(), 15, 16, sResult) == false);

    const std::string sMalformed(16, '\0');
    BOOST_REQUIRE(sDeserializer(sMalformed.data(),
                                sMalformed.size(),
                                16,
                                sResult) == false);

    std::string sFilled(16, '\xFF');
    BOOST_REQUIRE(sDeserializer(sFilled.data(),
                                sFilled.size(),
                                16,
                                sResult) == false);

    //
    // Truncated valid payload is rejected
    //
    BOOST_REQUIRE(sDeserializer(sBuffer.get(),
                                sBufferSize / 2,
                                16,
                                sResult) == false);
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    //
    // The payload version is mandatory: archives with version 0 (missing),
    // newer versions and unsupported older versions throw a std::runtime_error
    // from `serialize()`, which the app deserializer converts to `false`
    //
    FakeLoadingArchive sArchive;
    PersistenceQueueMessage sMessage;

    BOOST_REQUIRE_NO_THROW(sMessage.serialize(sArchive, 1));
    BOOST_REQUIRE_THROW(sMessage.serialize(sArchive, 0), std::runtime_error);
    BOOST_REQUIRE_THROW(sMessage.serialize(sArchive, 2), std::runtime_error);
}

BOOST_AUTO_TEST_SUITE_END();
// ======================================================================

// ======================================================================
BOOST_AUTO_TEST_SUITE(PersistentQueue_SerializationError_test_suite);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    //
    // User serializer exceptions are caught: `enqueue()` returns false and no
    // exception escapes
    //
    RemoveFeaturePath(FeatureFileSerialization);
    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        auto sQueue = ThrowingSerializerQueue_t::create(FeatureFileSerialization,
                                                        sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
        BOOST_REQUIRE_NO_THROW(
            BOOST_REQUIRE((*sQueue).enqueue(MakeFeatureMessage()) == false));
        BOOST_REQUIRE((*sQueue).empty());
    }

    RemoveFeaturePath(FeatureFileSerialization);
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    //
    // User deserializer exceptions are caught: `fetch()` returns Error and no
    // exception escapes
    //
    RemoveFeaturePath(FeatureFileSerialization);
    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        auto sQueue = ThrowingDeserializerQueue_t::create(
            FeatureFileSerialization,
            sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
        BOOST_REQUIRE((*sQueue).enqueue(MakeFeatureMessage()));

        PersistenceQueueMessage sValue;
        BOOST_REQUIRE_NO_THROW(
            BOOST_REQUIRE((*sQueue).fetch(sValue) ==
                          ThrowingDeserializerQueue_t::FetchResult::Error));
    }

    RemoveFeaturePath(FeatureFileSerialization);
}

BOOST_AUTO_TEST_CASE(test_case_003)
{
    //
    // Serializer output exceeding MaxRawDataSize is rejected after
    // serialization
    //
    RemoveFeaturePath(FeatureFileSerialization);
    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        auto sQueue = OversizeSerializerQueue_t::create(FeatureFileSerialization,
                                                        sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
        BOOST_REQUIRE((*sQueue).enqueue(MakeFeatureMessage()) == false);
        BOOST_REQUIRE((*sQueue).empty());
    }

    RemoveFeaturePath(FeatureFileSerialization);
}

BOOST_AUTO_TEST_CASE(test_case_004)
{
    //
    // Stored value larger than MaxRawDataSize is rejected before the
    // deserializer is called
    //
    RemoveFeaturePath(FeatureFileSerialization);
    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    {
        auto sQueue = FeatureQueue_t::create(FeatureFileSerialization,
                                             sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
        BOOST_REQUIRE((*sQueue).enqueue(MakeFeatureMessage()));
    }

    RawPutValue(FeatureFileSerialization,
                "queue:00000000000000000001",
                std::string(2048, 'X'));

    {
        auto sQueue = SmallReadQueue_t::create(FeatureFileSerialization,
                                               sEmptyKey);
        BOOST_REQUIRE(sQueue.has_value());
        PersistenceQueueMessage sValue;
        BOOST_REQUIRE((*sQueue).fetch(sValue) ==
                      SmallReadQueue_t::FetchResult::Error);
        BOOST_REQUIRE((*sQueue).size() == 1);
    }

    RemoveFeaturePath(FeatureFileSerialization);
}

BOOST_AUTO_TEST_SUITE_END();
// ======================================================================
