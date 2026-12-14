#define BOOST_TEST_MODULE UnitTest_001

#ifdef WIN32
#include <winsock2.h>
#include <windows.h>
#endif //  WIN32

#include <cmath>
#include <cstdlib>
#include <algorithm>
#include <rocksdb/env.h>
#include <boost/archive/binary_oarchive.hpp>
#include <boost/archive/binary_iarchive.hpp>
#include <boost/serialization/serialization.hpp>
#include <boost/test/included/unit_test.hpp>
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

namespace
{
constexpr double Epsylon = 0.000000001;

struct TestData
{
    std::string field1_{};
    std::string field2_{};
    std::size_t field3_{};
    double field4_{};
    std::int16_t field5_{};

    template<class Archive>
        void serialize(Archive& aArchive, const unsigned int aVersion) {
        aArchive & field1_;
        aArchive & field2_;
        aArchive & field3_;
        aArchive & field4_;
        aArchive & field5_;
    }
};

class Serializer
{
public:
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

class Deserializer
{
public:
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

constexpr char TestFile_128[] = "fifo_queue.16.128.db";
constexpr char TestFile_192[] = "fifo_queue.24.192.db";
constexpr char TestFile_256[] = "fifo_queue.32.256.db";

const std::string Key128 = "0123456789ABCDEF";
const std::string Key192 = "0123456789ABCDEFfedcba98";
const std::string Key256 = "0123456789ABCDEFfedcba9876543210";
const std::string IV128 = "qwertyasdfghzxcv";

#ifdef BLOCK_ENCRYPT_DECRYPT_TESTS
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
void doStreamEncryptDecryptTest(const std::string& aStreamName,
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
#endif //  STREAM_ENCRYPT_DECRYPT_TESTS

#ifdef SIMPLE_SERIALIZE_DESERIALIZE_TESTS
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

#ifdef SIMPLE_PERSISTENT_QUEUE_TESTS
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

    TestPersistentQueue_t sTestQueue(aDBFile, sEmptyKey);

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
    TestPersistentQueue_t sTestQueue(aDBFile, sEmptyKey);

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
        TestPersistentQueue_t sTestQueue(aDBFile, aKey);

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
        TestPersistentQueue_t sTestQueue(aDBFile, aKey);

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
//       (see AES_CTR_EncryptionProvider):
//         * magic       - "Encrypted" (9 bytes)
//         * key length  - 1 byte
//         * file key    - 16/24/32 bytes
//         * IV length   - 1 byte
//         * file IV     - 16 bytes (for a 128-bit key)
//         * zero padding up to 1024 bytes
//
constexpr std::size_t HeaderSize = 1024;
constexpr std::size_t HeaderMagicLength = 9;
constexpr std::size_t HeaderKeyLengthOffset = HeaderMagicLength;
constexpr std::size_t HeaderKeyOffset = HeaderKeyLengthOffset + 1;
constexpr std::size_t HeaderIVLengthOffset128 = HeaderKeyOffset + 16;
constexpr std::size_t HeaderIVOffset128 = HeaderIVLengthOffset128 + 1;

constexpr char HeaderTestFileName[] = "header_test_file";

std::vector<char> MakeValidEncryptionHeader()
{
    ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider sProvider{ROCKSDB_NAMESPACE::AESBlob(Key128)};
    std::vector<char> sHeader(HeaderSize, 0);

    auto sStatus = sProvider.CreateNewPrefix(HeaderTestFileName,
                                             sHeader.data(),
                                             sHeader.size());
    BOOST_REQUIRE(sStatus.ok());

    return sHeader;
}

ROCKSDB_NAMESPACE::Status TryCreateCipherStream(const std::vector<char>& aHeader,
                                                const std::size_t aSize)
{
    ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider sProvider{ROCKSDB_NAMESPACE::AESBlob(Key128)};
    ROCKSDB_NAMESPACE::Slice sPrefix(aHeader.data(), aSize);
    ROCKSDB_NAMESPACE::BlockAccessCipherStreamPtr_t sStream;

    return sProvider.CreateCipherStream(HeaderTestFileName,
                                        ROCKSDB_NAMESPACE::EnvOptions(),
                                        sPrefix,
                                        &sStream);
}
#endif //  ENCRYPTION_HEADER_VALIDATION_TESTS

class TestSuiteFixture_PersistentQueue
{
public:

    inline TestSuiteFixture_PersistentQueue()
    {
        std::error_code sErrorCode;
        std::filesystem::remove_all(TestFile_128, sErrorCode);
        std::filesystem::remove_all(TestFile_192, sErrorCode);
        std::filesystem::remove_all(TestFile_256, sErrorCode);
    }

    inline ~TestSuiteFixture_PersistentQueue()
    {
        std::error_code sErrorCode;
        std::filesystem::remove_all(TestFile_128, sErrorCode);
        std::filesystem::remove_all(TestFile_192, sErrorCode);
        std::filesystem::remove_all(TestFile_256, sErrorCode);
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
#if 0
#endif //  0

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
    sHeader.back() = 0x7F;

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

BOOST_AUTO_TEST_SUITE_END();
#endif //  ENCRYPTION_HEADER_VALIDATION_TESTS
// ======================================================================

BOOST_AUTO_TEST_SUITE(fake_test_suite);
BOOST_AUTO_TEST_CASE(test_case_001)
{
    BOOST_REQUIRE(true);
}
BOOST_AUTO_TEST_SUITE_END();
