#define ENCRYPTION_HEADER_VALIDATION_TESTS

#include "TestSupport.hpp"

BOOST_AUTO_TEST_SUITE(Encryption_Header_Validation_test_suite);

BOOST_AUTO_TEST_CASE(test_case_001)
{
    //
    // A valid header is parsed successfully and the resulting cipher
    // stream encrypts/decrypts data properly
    //
    auto sProviderResult = ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
        ROCKSDB_NAMESPACE::AESBlob(Key128));
    BOOST_REQUIRE(sProviderResult.has_value());
    const auto& sProvider = *sProviderResult;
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

    auto sStatus = sProvider->CreateCipherStream(HeaderTestFileName,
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
    const std::size_t sTruncatedSizes[] = { 0, 1, 8, 9, 10, 11, 26, 40, 58, 1023, HeaderSize - 1 };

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

    auto sProviderResult = ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider::Create(
        ROCKSDB_NAMESPACE::AESBlob(Key128));
    BOOST_REQUIRE(sProviderResult.has_value());
    const auto& sProvider = *sProviderResult;
    ROCKSDB_NAMESPACE::Slice sPrefix(sHeader.data(), sHeader.size());
    ROCKSDB_NAMESPACE::BlockAccessCipherStreamPtr_t sStream;

    const auto sStatus = sProvider->CreateCipherStream("another_test_file",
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
