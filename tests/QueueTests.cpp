#define SIMPLE_PERSISTENT_QUEUE_TESTS
#define CYCLIC_SIMPLE_PERSISTENT_QUEUE_TESTS
#define CYCLIC_REOPEN_PERSISTENT_QUEUE_TESTS
#define CYCLIC_REOPEN_ENCRYPTED_PERSISTENT_QUEUE_TESTS

#include "TestSupport.hpp"

BOOST_FIXTURE_TEST_SUITE(Simple_Persistent_Queue_test_suite,
                         TestSuiteFixture_PersistentQueue);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    constexpr std::size_t MaxRawDataSize = PersistentQueueLimits::RocksDBMaxRawDataSize;
    constexpr std::size_t BlockSize = ROCKSDB_NAMESPACE::AESBlockCipher::BlockSizeValue();

    doSimplePersistentQueueTest<Serializer, Deserializer, MaxRawDataSize, BlockSize>(TestFile_128);
}

BOOST_AUTO_TEST_SUITE_END();

BOOST_FIXTURE_TEST_SUITE(Cyclic_Simple_Persistent_Queue_test_suite,
                         TestSuiteFixture_PersistentQueue);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    constexpr std::size_t MaxRawDataSize =PersistentQueueLimits::RocksDBMaxRawDataSize;
    constexpr std::size_t BlockSize = ROCKSDB_NAMESPACE::AESBlockCipher::BlockSizeValue();

    doCyclicSimplePersistentQueueTest<Serializer, Deserializer, MaxRawDataSize, BlockSize>(TestFile_128);
}

BOOST_AUTO_TEST_SUITE_END();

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
