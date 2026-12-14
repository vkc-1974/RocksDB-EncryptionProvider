#include <cstring>
#include <algorithm>
#include <format>
#include <spdlog/spdlog.h>
#include <openssl/rand.h>
#include "AES_CTR_EncryptionProvider.h"

namespace ROCKSDB_NAMESPACE
{

AES_CTR_EncryptionProvider::AES_CTR_EncryptionProvider(const AESBlob& aKey)
    : key_(aKey)
{
    if (AESBlob::ValidateLength(key_.getLength(), AESBlob::BlobUsage::Key) == false) {
        throw std::runtime_error(std::format("[{0:s}] improper/unsupported key length [{1:d}]",
                                             __FUNCTION__,
                                             key_.getLength()));
    }
}

const char* AES_CTR_EncryptionProvider::Name() const
{
    return "AES_CTR_EncryptionProvider";
}

size_t AES_CTR_EncryptionProvider::GetPrefixLength() const
{
    //
    // File Prefix is intended to keep
    // * encryption magic code
    // * file unique IV (in encrypted format)
    // * ...
    return EncryptionHeaderLength;
}

Status AES_CTR_EncryptionProvider::CreateNewPrefix(const std::string& aFName,
                                                   char* aPrefix,
                                                   size_t aPrefixLength) const
{
    spdlog::debug("[{0:s}] Create a Prefix to [{1:s}] file, [{2:d}] length",
                  __FUNCTION__,
                  aFName,
                  aPrefixLength);

    if (aPrefixLength != GetPrefixLength()) {
        return IOStatus::Corruption(std::format("[{0:s}] Invalid prefix length [{1:d}] for [{2:s}] "
                                                "expected value [{3:d}]",
                                                __FUNCTION__,
                                                aPrefixLength,
                                                aFName,
                                                GetPrefixLength()));
    }

    auto sStatus = WriteEncryptionHeader(aPrefix, aPrefixLength);

    if (!sStatus.ok()) {
        sStatus = Status::CopyAppendMessage(sStatus, " in ", aFName);
        return sStatus;
    }

    return Status::OK();
}

Status AES_CTR_EncryptionProvider::CreateCipherStream(const std::string& aFName,
                                                      const EnvOptions& aOptions,
                                                      Slice& aPrefix,
                                                      BlockAccessCipherStreamPtr_t* aResult)
{
    spdlog::debug("[{0:s}] Create new Cipher Stream to [{1:s}] file",
                  __FUNCTION__,
                  aFName);
    //
    // Note: RocksDB `Encryption Provider` creates a separate `Cipher Stream`
    //       to every file in the Database; this is quite simple implementation
    //       and just uses the same encryprion key for everything; it can be
    //       improvemed in future releases:
    //       * add a unique encryption key to every file that is kept (in encrypted
    //         format) in the file's header
    FileEncryptionInfo sFileInfo;
    Status sStatus = ReadEncryptionHeader(aPrefix, sFileInfo);
    if (!sStatus.ok()) {
        sStatus = Status::CopyAppendMessage(sStatus, " in ", aFName);
        return sStatus;
    }

    AES_CTR_CipherStreamPtr_t sCipherStream;

    sStatus = NewAESCTRCipherStream(sFileInfo, sCipherStream);

    if (!sStatus.ok()) {
        sStatus = Status::CopyAppendMessage(sStatus, " in ", aFName);
        return sStatus;
    }

    *aResult = std::move(sCipherStream);

    return Status::OK();
}

Status AES_CTR_EncryptionProvider::AddCipher(const std::string& aDescriptor,
                                             const char* aCipher,
                                             size_t aLen,
                                             bool aForWrite)
{
    return Status::NotSupported();
}

Status AES_CTR_EncryptionProvider::GenerateFileKey(const size_t aKeySize, AESBlob& aFileKey)
{
    unsigned char* sBuffer = aFileKey.getBlobToUpdate().data();

    if (RAND_bytes(sBuffer, static_cast<int>(aKeySize)) != 1) {
        return Status::IOError(std::format("[{0:s}] Failed to generate random key",
                                           __FUNCTION__));
    }
    aFileKey.setLength(aKeySize);
    return Status::OK();
}

Status AES_CTR_EncryptionProvider::EncryptFileKey(AESBlob& aFileKey) const
{
    const uint64_t sInitialIVHigh = 0;
    const uint64_t sInitialIVLow = 0;
    const uint64_t sFileOffset = 0;
    unsigned char* sBuffer = aFileKey.getBlobToUpdate().data();
    const size_t sKeyLength = aFileKey.getLength();

    return AES_CTR_CipherStream::Cipher(key_,
                                        sInitialIVHigh,
                                        sInitialIVLow,
                                        sFileOffset,
                                        sBuffer,
                                        sKeyLength,
                                        AES_CTR_CipherStream::EncryptType::Encrypt);
}

Status AES_CTR_EncryptionProvider::DecryptFileKey(AESBlob& aFileKey) const
{
    const uint64_t sInitialIVHigh = 0;
    const uint64_t sInitialIVLow = 0;
    const uint64_t sFileOffset = 0;
    unsigned char* sBuffer = aFileKey.getBlobToUpdate().data();
    const size_t sKeyLength = aFileKey.getLength();

    return AES_CTR_CipherStream::Cipher(key_,
                                        sInitialIVHigh,
                                        sInitialIVLow,
                                        sFileOffset,
                                        sBuffer,
                                        sKeyLength,
                                        AES_CTR_CipherStream::EncryptType::Decrypt);
}

Status AES_CTR_EncryptionProvider::WriteEncryptionHeader(char* aPrefixBuf,
                                                         const std::size_t aPrefixBufLength) const
{
    spdlog::debug("[{0:s}] Prepare new Encryption Header, [{1:d}] length",
                  __FUNCTION__,
                  aPrefixBufLength);

    if (aPrefixBuf == nullptr || aPrefixBufLength < EncryptionHeaderLength) {
        return Status::InvalidArgument(std::format("[{0:s}] Invalid prefix buffer length [{1:d}], "
                                                   "expected at least [{2:d}]",
                                                   __FUNCTION__,
                                                   aPrefixBufLength,
                                                   EncryptionHeaderLength));
    }

    char* sPtr = aPrefixBuf;

    //
    // * Write the encryption header magic
    std::memcpy(sPtr, EncryptionHeaderMagic, EncryptionHeaderMagicLength);
    sPtr += EncryptionHeaderMagicLength;

    //
    // * Generate a file key
    AESBlob sFileKey;
    Status sStatus = GenerateFileKey(key_.getLength(), sFileKey);

    if (!sStatus.ok()) {
        return sStatus;
    }
    //
    // * Encrypt the file key generated
    sStatus = EncryptFileKey(sFileKey);
    if (!sStatus.ok()) {
        return sStatus;
    }

    //
    // * Write the encrypted file key
    //
    // Note: just a hack: as key/iv length is smaller than 255 thus
    // blob length is saved as `unsigned char` to avoid possible
    // endianness problems
    *sPtr = static_cast<unsigned char>(sFileKey.getLength());
    sPtr += sizeof(unsigned char);
    std::memcpy(sPtr, sFileKey.getBlob().data(), sFileKey.getLength());
    sPtr += sFileKey.getLength();

    //
    // * Generate a file IV
    //
    // Note: the IV is the 128-bit initial CTR counter block, thus exactly
    //       `AESMaxIVLength` (16) bytes are generated and accepted by the
    //       header
    //
    AESBlob sFileIV;
    sStatus = GenerateFileKey(AESBlob::AESMaxIVLength, sFileIV);
    if (!sStatus.ok()) {
        return sStatus;
    }

    //
    // * Write file IV (it is quite reliable to keep it in plain format)
    //
    // Note: just a hack: as key/iv length is smaller than 255 thus
    // blob length is saved as `unsigned char` to avoid possible
    // endianness problems
    *sPtr = static_cast<unsigned char>(sFileIV.getLength());
    sPtr += sizeof(unsigned char);
    std::memcpy(sPtr, sFileIV.getBlob().data(), sFileIV.getLength());
    sPtr += sFileIV.getLength();

    std::memset(sPtr, 0, EncryptionHeaderLength - static_cast<std::size_t>(sPtr - aPrefixBuf));
    return Status::OK();
}

Status AES_CTR_EncryptionProvider::ReadBlob(const char*& aPtr,
                                            std::size_t& aRemaining,
                                            const AESBlob::BlobUsage aUsage,
                                            AESBlob& aResult)
{
    const char* sBlobName = (aUsage == AESBlob::BlobUsage::Key) ? "key" : "IV";

    if (aRemaining < sizeof(unsigned char)) {
        return Status::Corruption(std::format("[{0:s}] Encryption header is truncated: "
                                              "{1:s} length is missing",
                                              __FUNCTION__,
                                              sBlobName));
    }

    //
    // Note: `char` may be signed thus it is converted via `unsigned char`
    //       to avoid a negative/huge length value
    const std::size_t sLength = static_cast<unsigned char>(*aPtr);
    ++aPtr;
    --aRemaining;

    //
    // Note: the IV slot keeps the 128-bit initial CTR counter block thus only
    //       `AESMaxIVLength` (16) bytes are accepted
    if (AESBlob::ValidateLength(sLength, aUsage) == false) {
        return Status::Corruption(std::format("[{0:s}] Unsupported {1:s} length [{2:d}] "
                                              "in encryption header",
                                              __FUNCTION__,
                                              sBlobName,
                                              sLength));
    }

    if (sLength > aRemaining) {
        return Status::Corruption(std::format("[{0:s}] {1:s} length [{2:d}] exceeds "
                                              "the remaining header size [{3:d}]",
                                              __FUNCTION__,
                                              sBlobName,
                                              sLength,
                                              aRemaining));
    }

    if (AESBlob::TryCreate(aPtr, sLength, aUsage, aResult) == false) {
        return Status::Corruption(std::format("[{0:s}] Failed to read {1:s} "
                                              "from encryption header",
                                              __FUNCTION__,
                                              sBlobName));
    }

    aPtr += sLength;
    aRemaining -= sLength;

    return Status::OK();
}

Status AES_CTR_EncryptionProvider::ReadEncryptionHeader(const Slice& aPrefix,
                                                        AES_CTR_EncryptionProvider::FileEncryptionInfo& aFileInfoData) const
{
    spdlog::debug("[{0:s}] Read Encryption Header, [{1:d}] length",
                  __FUNCTION__,
                  aPrefix.size());

    if (aPrefix.size() < EncryptionHeaderLength) {
        return Status::Corruption(std::format("[{0:s}] Encryption header is truncated, "
                                              "expected at least [{1:d}] bytes but got [{2:d}]",
                                              __FUNCTION__,
                                              EncryptionHeaderLength,
                                              aPrefix.size()));
    }

    //
    // * Check the encryption header magic
    if (aPrefix.starts_with(Slice(EncryptionHeaderMagic,
                                  EncryptionHeaderMagicLength)) == false) {
        return Status::Corruption(std::format("[{0:s}] Invalid encryption header magic",
                                              __FUNCTION__));
    }

    const char* sPtr = aPrefix.data() + EncryptionHeaderMagicLength;
    std::size_t sRemaining = EncryptionHeaderLength - EncryptionHeaderMagicLength;

    //
    // * Read encrypted file key
    AESBlob sFileKey;
    Status sStatus = ReadBlob(sPtr, sRemaining, AESBlob::BlobUsage::Key, sFileKey);
    if (!sStatus.ok()) {
        return sStatus;
    }

    //
    // * Read file IV
    AESBlob sFileIV;
    sStatus = ReadBlob(sPtr, sRemaining, AESBlob::BlobUsage::IV, sFileIV);
    if (!sStatus.ok()) {
        return sStatus;
    }

    //
    // * The rest of the header is expected to be zeroed
    if (std::all_of(sPtr,
                    sPtr + sRemaining,
                    [](const char aValue) { return aValue == 0; }) == false) {
        return Status::Corruption(std::format("[{0:s}] Unexpected non-zero data "
                                              "in encryption header padding",
                                              __FUNCTION__));
    }

    //
    // Decrypt file key extracted; note it is done after the whole header
    // is successfully parsed thus the output value is not modified on failure
    sStatus = DecryptFileKey(sFileKey);
    if (!sStatus.ok()) {
        return sStatus;
    }

    aFileInfoData.key_ = std::move(sFileKey);
    aFileInfoData.iv_ = std::move(sFileIV);

    return Status::OK();
}

Status AES_CTR_EncryptionProvider::NewAESCTRCipherStream(const AES_CTR_EncryptionProvider::FileEncryptionInfo& aFileInfo,
                                                         AES_CTR_CipherStreamPtr_t& aResultStream) const
{
    // Note: This is quite simple implementation and just uses the same encryprion key
    //       for everything; it can be improvemed in future releases
    auto sCipherStream = std::make_unique<AES_CTR_CipherStreamPtr_t::element_type>(aFileInfo.key_,
                                                                                   aFileInfo.iv_);
    aResultStream = std::move(sCipherStream);
    return Status::OK();
}

}  // namespace ROCKSDB_NAMESPACE
