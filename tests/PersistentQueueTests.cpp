#define PERSISTENT_QUEUE_ATOMICITY_TESTS
#define PERSISTENT_QUEUE_CREATE_TESTS
#define PERSISTENT_QUEUE_COMPRESSION_TESTS

#include "TestSupport.hpp"

BOOST_AUTO_TEST_SUITE(PersistentQueue_Atomicity_test_suite);

namespace
{
using AtomicityQueue_t = PersistentQueue<TestData,
                                         Serializer,
                                         Deserializer,
                                         PersistentQueueLimits::RocksDBMaxRawDataSize,
                                         PersistentQueueLimits::RecommendedAlignment>;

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
                                       PersistentQueueLimits::RecommendedAlignment>;

/**
 * @brief File system wrapper that can inject new-file failures on demand.
 *
 * Used to exercise the `false` return path of `PersistentQueue::close()`:
 * once `failNewWritableFile` is set, `DB::Flush()` cannot create an SST file
 * and the flush fails.
 */
class FailingWritableFileSystem final: public rocksdb::FileSystemWrapper
{
public:
    /**
     * @brief Wraps @p aTarget; failure injection starts disabled.
     *
     * @param[in] aTarget File system to delegate to.
     */
    explicit FailingWritableFileSystem(
        const std::shared_ptr<rocksdb::FileSystem>& aTarget)
        : rocksdb::FileSystemWrapper(aTarget)
    {
    }

    /// @brief When `true`, every `NewWritableFile()` call fails.
    bool failNewWritableFile = false;

    /**
     * @brief Returns the file system name.
     *
     * @return File system name string.
     */
    const char* Name() const override
    {
        return "FailingWritableFileSystem";
    }

    /**
     * @brief Creates a new file or fails when injection is enabled.
     *
     * @param[in]  aFileName    File path.
     * @param[in]  aFileOptions File options.
     * @param[out] aResult      Created file on success.
     * @param[out] aDebugContext Optional debug context.
     *
     * @return I/O status of the operation.
     */
    rocksdb::IOStatus NewWritableFile(
        const std::string& aFileName,
        const rocksdb::FileOptions& aFileOptions,
        std::unique_ptr<rocksdb::FSWritableFile>* aResult,
        rocksdb::IODebugContext* aDebugContext) override
    {
        if (failNewWritableFile) {
            return rocksdb::IOStatus::IOError(
                "injected NewWritableFile failure");
        }
        return rocksdb::FileSystemWrapper::NewWritableFile(
            aFileName, aFileOptions, aResult, aDebugContext);
    }
};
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

        BOOST_REQUIRE(sQueue.close() == true);
        BOOST_REQUIRE(sQueue.close() == true); // idempotent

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

BOOST_AUTO_TEST_CASE(test_case_007)
{
    //
    // `close()` reports a failed flush as `false`, still releases the database
    // so a repeated `close()` reports success and later operations fail
    // without touching the handle
    //
    std::error_code sErrorCode;
    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);

    ROCKSDB_NAMESPACE::AESBlob sEmptyKey;

    auto sFileSystem = std::make_shared<FailingWritableFileSystem>(
        rocksdb::Env::Default()->GetFileSystem());
    auto sBaseEnv = rocksdb::NewCompositeEnv(sFileSystem);
    BOOST_REQUIRE(sBaseEnv != nullptr);

    auto sResult = AtomicityQueue_t::createWithBaseEnv(TestFile_Atomicity,
                                                       sEmptyKey,
                                                       PersistentQueueOptions{},
                                                       *sBaseEnv);
    BOOST_REQUIRE(sResult.has_value());

    AtomicityQueue_t& sQueue = *sResult;
    BOOST_REQUIRE(sQueue.enqueue(TestArray[0]) == true);

    sFileSystem->failNewWritableFile = true;
    BOOST_REQUIRE(sQueue.close() == false);
    BOOST_REQUIRE(sQueue.close() == true); // handle already released
    BOOST_REQUIRE(sQueue.flush() == true);
    BOOST_REQUIRE(sQueue.enqueue(TestArray[1]) == false);
    BOOST_REQUIRE(sQueue.empty() == false);
    BOOST_REQUIRE_EQUAL(sQueue.size(), 1);
    BOOST_REQUIRE(sQueue.pop() == false);

    std::filesystem::remove_all(TestFile_Atomicity, sErrorCode);
}

BOOST_AUTO_TEST_SUITE_END();

BOOST_FIXTURE_TEST_SUITE(PersistentQueue_Create_test_suite,
                         TestSuiteFixture_PersistentQueue);

namespace
{
using CreateQueue_t = PersistentQueue<TestData,
                                      Serializer,
                                      Deserializer,
                                      PersistentQueueLimits::RocksDBMaxRawDataSize,
                                      PersistentQueueLimits::RecommendedAlignment>;

/// @brief Total length of the encryption header (file prefix).
constexpr std::size_t QueueHeaderSize = 4096;

/// @brief Length of the encryption header magic (`"Encrypted"`).
constexpr std::size_t QueueHeaderMagicLength = 9;

/// @brief Offset of the format version field.
constexpr std::size_t QueueHeaderVersionOffset = QueueHeaderMagicLength;

/// @brief Offset of the flags field.
constexpr std::size_t QueueHeaderFlagsOffset = QueueHeaderVersionOffset + 1;

/// @brief Offset of the file key length field.
constexpr std::size_t QueueHeaderKeyLengthOffset = 32;

/// @brief Offset of the file key (the first byte after its length).
constexpr std::size_t QueueHeaderKeyOffset = QueueHeaderKeyLengthOffset + 1;

/// @brief Supported header format version.
constexpr unsigned char QueueHeaderVersion = 2;

/**
 * @brief Reads the header prefix of a queue file.
 *
 * @param[in] aFile File path.
 *
 * @return Up to `QueueHeaderSize` leading bytes of the file.
 */
std::string ReadQueueFilePrefix(const std::filesystem::path& aFile)
{
    std::string sData(QueueHeaderSize, '\0');
    std::ifstream sInput(aFile, std::ios::binary);
    sInput.read(sData.data(), static_cast<std::streamsize>(sData.size()));
    sData.resize(static_cast<std::size_t>(sInput.gcount()));
    return sData;
}

/**
 * @brief Checks that a file prefix is an authenticated v2 header.
 *
 * @param[in] aHeader First bytes of a file.
 *
 * @return `true` if the prefix has the expected magic, version and flags.
 */
bool HasValidEncryptionHeader(const std::string& aHeader)
{
    if (aHeader.size() < QueueHeaderSize) {
        return false;
    }
    if (aHeader.compare(0, QueueHeaderMagicLength, "Encrypted") != 0) {
        return false;
    }
    if (static_cast<unsigned char>(aHeader[QueueHeaderVersionOffset]) != QueueHeaderVersion) {
        return false;
    }
    return (static_cast<unsigned char>(aHeader[QueueHeaderFlagsOffset]) & 0x01) != 0;
}

/**
 * @brief Extracts the plain file IV from an encryption header.
 *
 * @param[in] aHeader Header bytes.
 * @param[in] aKey    Master key (its length selects the header layout).
 *
 * @return 16-byte file IV stored in the header.
 */
std::string ExtractQueueFileIV(const std::string& aHeader,
                               const std::string& aKey)
{
    const std::size_t sKeyLen = static_cast<unsigned char>(aHeader[QueueHeaderKeyLengthOffset]);
    BOOST_REQUIRE_EQUAL(sKeyLen, aKey.size());

    const std::size_t sIVLengthOffset = QueueHeaderKeyOffset + sKeyLen;
    const std::size_t sIVLength = static_cast<unsigned char>(aHeader[sIVLengthOffset]);
    BOOST_REQUIRE_EQUAL(sIVLength, 16);

    return aHeader.substr(sIVLengthOffset + 1, sIVLength);
}

/**
 * @brief Snapshots headers of all WAL and SST files in a queue directory.
 *
 * @param[in] aDBDir Queue database directory.
 *
 * @return Map from file name to its encryption header.
 */
std::map<std::string, std::string> SnapshotEncryptedQueueHeaders(
    const std::filesystem::path& aDBDir)
{
    std::map<std::string, std::string> sHeaders;

    for (const auto& sEntry: std::filesystem::directory_iterator(aDBDir)) {
        if (!sEntry.is_regular_file()) {
            continue;
        }
        const std::string sExtension = sEntry.path().extension().string();
        if (sExtension != ".sst" && sExtension != ".log") {
            continue;
        }

        std::string sHeader = ReadQueueFilePrefix(sEntry.path());
        BOOST_REQUIRE_MESSAGE(HasValidEncryptionHeader(sHeader),
                              "File [" << sEntry.path().string()
                                       << "] does not have a valid encrypted header");
        sHeaders.emplace(sEntry.path().filename().string(), std::move(sHeader));
    }

    return sHeaders;
}

/**
 * @brief Collects file IVs of a header snapshot, checking uniqueness.
 *
 * @param[in] aHeaders Map from file name to encryption header.
 * @param[in] aKey     Master key string.
 *
 * @return Set of unique file IVs.
 */
std::set<std::string> CollectQueueFileIVs(const std::map<std::string, std::string>& aHeaders,
                                          const std::string& aKey)
{
    std::set<std::string> sIVs;

    for (const auto& [sName, sHeader]: aHeaders) {
        const std::string sIV = ExtractQueueFileIV(sHeader, aKey);
        BOOST_REQUIRE_MESSAGE(sIVs.insert(sIV).second,
                              "File [" << sName << "] reuses the file IV of another file");
    }

    return sIVs;
}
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

    BOOST_REQUIRE(sQueue.close() == true);

    auto sReopened = CreateQueue_t::create(TestFile_Create, sEmptyKey);
    BOOST_REQUIRE(sReopened.has_value() == true);
    BOOST_REQUIRE_EQUAL((*sReopened).size(), 1);
    BOOST_REQUIRE((*sReopened).get(sValue) == true);
    BOOST_REQUIRE(sValue.field1_ == TestArray[0].field1_);
    BOOST_REQUIRE((*sReopened).pop() == true);
    BOOST_REQUIRE((*sReopened).empty() == true);
}

BOOST_AUTO_TEST_CASE(test_case_005)
{
    //
    // Reopening an encrypted queue and appending data must create files with
    // fresh encryption headers/IVs, while preserving the old FIFO contents
    //
    std::error_code sErrorCode;
    std::filesystem::remove_all(TestFile_Recycle, sErrorCode);

    ROCKSDB_NAMESPACE::AESBlob sKey(Key128);

    std::map<std::string, std::string> sHeadersBefore;
    std::set<std::string> sIVsBefore;
    {
        CreateQueue_t sQueue = OpenTestQueue<CreateQueue_t>(TestFile_Recycle, sKey);
        for (std::size_t sIdx = 0; sIdx < 4; ++sIdx) {
            BOOST_REQUIRE(sQueue.enqueue(TestArray[sIdx]) == true);
        }
        BOOST_REQUIRE(sQueue.flush() == true);

        sHeadersBefore = SnapshotEncryptedQueueHeaders(TestFile_Recycle);
        BOOST_REQUIRE(sHeadersBefore.empty() == false);
        sIVsBefore = CollectQueueFileIVs(sHeadersBefore, Key128);
    }

    std::map<std::string, std::string> sHeadersAfter;
    {
        CreateQueue_t sQueue = OpenTestQueue<CreateQueue_t>(TestFile_Recycle, sKey);
        BOOST_REQUIRE(sQueue.enqueue(TestArray[4]) == true);
        BOOST_REQUIRE(sQueue.enqueue(TestArray[5]) == true);
        BOOST_REQUIRE(sQueue.flush() == true);

        sHeadersAfter = SnapshotEncryptedQueueHeaders(TestFile_Recycle);
        BOOST_REQUIRE(sHeadersAfter.empty() == false);
        const std::set<std::string> sIVsAfter = CollectQueueFileIVs(sHeadersAfter, Key128);

        std::size_t sNewFiles = 0;
        for (const auto& [sName, sHeader]: sHeadersAfter) {
            if (sHeadersBefore.contains(sName)) {
                continue;
            }
            ++sNewFiles;
            const std::string sIV = ExtractQueueFileIV(sHeader, Key128);
            BOOST_REQUIRE_MESSAGE(sIVsBefore.contains(sIV) == false,
                                  "New file [" << sName << "] reused an encryption IV of an old file");
        }
        BOOST_REQUIRE(sNewFiles > 0);
        (void)sIVsAfter;
    }

    {
        CreateQueue_t sQueue = OpenTestQueue<CreateQueue_t>(TestFile_Recycle, sKey);
        TestData sValue;
        for (std::size_t sIdx = 0; sIdx < 6; ++sIdx) {
            BOOST_REQUIRE(sQueue.fetch(sValue) == CreateQueue_t::FetchResult::Ok);
            BOOST_REQUIRE(sValue.field1_ == TestArray[sIdx].field1_);
            BOOST_REQUIRE(sValue.field2_ == TestArray[sIdx].field2_);
            BOOST_REQUIRE(sValue.field3_ == TestArray[sIdx].field3_);
            BOOST_REQUIRE(std::abs(sValue.field4_ - TestArray[sIdx].field4_) <= Epsylon);
            BOOST_REQUIRE(sValue.field5_ == TestArray[sIdx].field5_);
            BOOST_REQUIRE(sQueue.pop() == true);
        }
        BOOST_REQUIRE(sQueue.empty() == true);
    }
}

BOOST_AUTO_TEST_CASE(test_case_006)
{
    //
    // Unknown compression enum values are rejected before opening RocksDB
    //
    std::error_code sErrorCode;
    std::filesystem::remove_all(TestFile_Create, sErrorCode);

    ROCKSDB_NAMESPACE::AESBlob sEmptyKey;
    PersistentQueueOptions sOptions;
    sOptions.compression = static_cast<PersistentQueueCompression>(99);

    const auto sResult = CreateQueue_t::create(TestFile_Create, sEmptyKey, sOptions);
    BOOST_REQUIRE(sResult.has_value() == false);
    BOOST_REQUIRE(sResult.error().find("compression") != std::string::npos);
    BOOST_REQUIRE(std::filesystem::exists(TestFile_Create, sErrorCode) == false);
}

BOOST_AUTO_TEST_SUITE_END();

BOOST_FIXTURE_TEST_SUITE(PersistentQueue_Compression_test_suite,
                         TestSuiteFixture_PersistentQueue);

namespace
{
using CompressionQueue_t = PersistentQueue<TestData,
                                           Serializer,
                                           Deserializer,
                                           PersistentQueueLimits::RocksDBMaxRawDataSize,
                                           PersistentQueueLimits::RecommendedAlignment>;

/**
 * @brief Builds a large, highly compressible test element.
 *
 * @return Test element with repetitive strings.
 */
TestData MakeCompressibleTestData()
{
    TestData sData = TestArray[1];
    sData.field1_ = std::string(24 * 1024, 'T');
    sData.field2_ = std::string(8 * 1024, 'M');
    return sData;
}

/**
 * @brief Sums the sizes of all SST files in a queue directory.
 *
 * @param[in] aDBDir Queue database directory.
 *
 * @return Total SST file size in bytes.
 */
std::size_t MeasureSstBytes(const std::filesystem::path& aDBDir)
{
    std::size_t sBytes = 0;
    for (const auto& sEntry: std::filesystem::directory_iterator(aDBDir)) {
        if (sEntry.is_regular_file() && sEntry.path().extension() == ".sst") {
            sBytes += static_cast<std::size_t>(sEntry.file_size());
        }
    }
    return sBytes;
}

/**
 * @brief Writes compressible records into a queue and measures SSTs.
 *
 * Also checks that the queue survives close/reopen and reads back the data
 * correctly with the selected compression algorithm. Works for both
 * encrypted (non-empty key) and plain (empty key) queues.
 *
 * @param[in] aKey     Master key or an empty blob.
 * @param[in] aOptions Queue options.
 *
 * @return Total size of the created SST files in bytes.
 */
std::size_t MeasureQueueSstBytes(const ROCKSDB_NAMESPACE::AESBlob& aKey,
                                 const PersistentQueueOptions& aOptions)
{
    constexpr std::size_t ElementCount = 16;

    std::error_code sErrorCode;
    std::filesystem::remove_all(TestFile_Compression, sErrorCode);

    const TestData sPayload = MakeCompressibleTestData();
    std::size_t sSstBytes = 0;

    {
        CompressionQueue_t sQueue =
            OpenTestQueue<CompressionQueue_t>(TestFile_Compression, aKey, aOptions);
        for (std::size_t sIdx = 0; sIdx < ElementCount; ++sIdx) {
            BOOST_REQUIRE(sQueue.enqueue(sPayload) == true);
        }
        BOOST_REQUIRE(sQueue.flush() == true);
        sSstBytes = MeasureSstBytes(TestFile_Compression);
    }

    BOOST_REQUIRE(sSstBytes > 0);

    {
        CompressionQueue_t sQueue =
            OpenTestQueue<CompressionQueue_t>(TestFile_Compression, aKey, aOptions);
        TestData sValue;
        BOOST_REQUIRE(sQueue.fetch(sValue) == CompressionQueue_t::FetchResult::Ok);
        BOOST_REQUIRE(sValue.field1_ == sPayload.field1_);
        BOOST_REQUIRE(sValue.field2_ == sPayload.field2_);
        BOOST_REQUIRE(sQueue.pop() == true);
    }

    return sSstBytes;
}

/**
 * @brief Returns a short name of a compression option for test messages.
 *
 * @param[in] aCompression Compression option.
 *
 * @return Human-readable option name.
 */
const char* CompressionName(const PersistentQueueCompression aCompression)
{
    switch (aCompression) {
        case PersistentQueueCompression::None:
            return "None";
        case PersistentQueueCompression::Zlib:
            return "Zlib";
        case PersistentQueueCompression::Lz4:
            return "Lz4";
        case PersistentQueueCompression::Zstd:
            return "Zstd";
    }
    return "Unknown";
}
} // namespace

BOOST_AUTO_TEST_CASE(test_case_001)
{
    //
    // Every supported compression option must round-trip through both a plain
    // and an encrypted queue, including close/reopen (decompression after
    // decryption), i.e. compression is independent of encryption
    //
    constexpr std::array<PersistentQueueCompression, 4> Compressions = {
        PersistentQueueCompression::None,
        PersistentQueueCompression::Zlib,
        PersistentQueueCompression::Lz4,
        PersistentQueueCompression::Zstd
    };

    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;
    const ROCKSDB_NAMESPACE::AESBlob sEncryptedKey(Key128);
    const ROCKSDB_NAMESPACE::AESBlob* const Keys[] = {&sEmptyKey, &sEncryptedKey};

    for (const ROCKSDB_NAMESPACE::AESBlob* pKey: Keys) {
        for (const PersistentQueueCompression sCompression: Compressions) {
            std::error_code sErrorCode;
            std::filesystem::remove_all(TestFile_Compression, sErrorCode);

            PersistentQueueOptions sOptions;
            sOptions.compression = sCompression;

            {
                CompressionQueue_t sQueue =
                    OpenTestQueue<CompressionQueue_t>(TestFile_Compression, *pKey, sOptions);
                for (const auto& sOriginal: TestArray) {
                    BOOST_REQUIRE(sQueue.enqueue(sOriginal) == true);
                }
                BOOST_REQUIRE(sQueue.flush() == true);
            }

            {
                CompressionQueue_t sQueue =
                    OpenTestQueue<CompressionQueue_t>(TestFile_Compression, *pKey, sOptions);
                TestData sValue;
                for (const auto& sOriginal: TestArray) {
                    BOOST_REQUIRE(sQueue.fetch(sValue) == CompressionQueue_t::FetchResult::Ok);
                    BOOST_REQUIRE(sValue.field1_ == sOriginal.field1_);
                    BOOST_REQUIRE(sValue.field2_ == sOriginal.field2_);
                    BOOST_REQUIRE(sValue.field3_ == sOriginal.field3_);
                    BOOST_REQUIRE(std::abs(sValue.field4_ - sOriginal.field4_) <= Epsylon);
                    BOOST_REQUIRE(sValue.field5_ == sOriginal.field5_);
                    BOOST_REQUIRE(sQueue.pop() == true);
                }
                BOOST_REQUIRE(sQueue.empty() == true);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(test_case_002)
{
    //
    // Compression must reduce SST size for repetitive data for both plain
    // and encrypted queues (compression happens before encryption)
    //
    constexpr std::array<PersistentQueueCompression, 3> Compressions = {
        PersistentQueueCompression::Zlib,
        PersistentQueueCompression::Lz4,
        PersistentQueueCompression::Zstd
    };

    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;
    const ROCKSDB_NAMESPACE::AESBlob sEncryptedKey(Key128);
    const ROCKSDB_NAMESPACE::AESBlob* const Keys[] = {&sEmptyKey, &sEncryptedKey};

    PersistentQueueOptions sNoneOptions;
    sNoneOptions.compression = PersistentQueueCompression::None;

    for (const ROCKSDB_NAMESPACE::AESBlob* pKey: Keys) {
        const std::size_t sNoneBytes = MeasureQueueSstBytes(*pKey, sNoneOptions);

        for (const PersistentQueueCompression sCompression: Compressions) {
            PersistentQueueOptions sOptions;
            sOptions.compression = sCompression;

            const auto sStart = std::chrono::steady_clock::now();
            const std::size_t sCompressedBytes =
                MeasureQueueSstBytes(*pKey, sOptions);
            const auto sElapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - sStart);

            BOOST_TEST_MESSAGE("Queue compression [" << CompressionName(sCompression)
                                 << "] (" << (pKey == &sEncryptedKey ? "encrypted" : "plain")
                                 << "): SST bytes = [" << sCompressedBytes
                                 << "] vs none = [" << sNoneBytes
                                 << "], elapsed = [" << sElapsed.count() << "] ms");

            BOOST_REQUIRE_MESSAGE(sCompressedBytes * 2 < sNoneBytes,
                                  "Compression option [" << CompressionName(sCompression)
                                                         << "] did not reduce SST size: ["
                                                         << sCompressedBytes << "] vs ["
                                                         << sNoneBytes << "]");
        }
    }
}

BOOST_AUTO_TEST_CASE(test_case_003)
{
    //
    // Default queue options enable zlib compression independently of the
    // encryption key
    //
    const PersistentQueueOptions sDefaultOptions;
    BOOST_REQUIRE(sDefaultOptions.compression == PersistentQueueCompression::Zlib);

    PersistentQueueOptions sNoneOptions;
    sNoneOptions.compression = PersistentQueueCompression::None;

    const ROCKSDB_NAMESPACE::AESBlob sEmptyKey;
    const ROCKSDB_NAMESPACE::AESBlob sEncryptedKey(Key128);

    const std::size_t sPlainNone = MeasureQueueSstBytes(sEmptyKey, sNoneOptions);
    const std::size_t sPlainDefault = MeasureQueueSstBytes(sEmptyKey, sDefaultOptions);
    BOOST_REQUIRE(sPlainDefault * 2 < sPlainNone);

    const std::size_t sEncryptedNone = MeasureQueueSstBytes(sEncryptedKey, sNoneOptions);
    const std::size_t sEncryptedDefault = MeasureQueueSstBytes(sEncryptedKey, sDefaultOptions);
    BOOST_REQUIRE(sEncryptedDefault * 2 < sEncryptedNone);
}

BOOST_AUTO_TEST_SUITE_END();
