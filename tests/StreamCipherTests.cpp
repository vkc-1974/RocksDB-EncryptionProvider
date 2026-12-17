#define STREAM_ENCRYPT_DECRYPT_TESTS

#include "TestSupport.hpp"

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
