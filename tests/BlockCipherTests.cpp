#define BLOCK_ENCRYPT_DECRYPT_TESTS

#include "TestSupport.hpp"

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
