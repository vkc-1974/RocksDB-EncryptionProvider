#include <algorithm>
#include <cstring>
#include <format>
#include <spdlog/spdlog.h>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include "AES_CTR_EncryptionProvider.h"
#include "AES_CTR_Internal.h"

namespace ROCKSDB_NAMESPACE
{
AES_CTR_EncryptionProvider::AES_CTR_EncryptionProvider(
    const AESBlob& aKey,
    const AES_EncryptionProviderOptions& aOptions)
    : options_(aOptions),
      key_(aKey),
      keyId_(aOptions.keyId.value_or(ComputeKeyId(aKey)))
{
}

std::expected<std::shared_ptr<AES_CTR_EncryptionProvider>, std::string>
AES_CTR_EncryptionProvider::Create(const AESBlob& aKey,
                                   const AES_EncryptionProviderOptions& aOptions)
{
    if (aOptions.cipher != AES_EncryptionCipher::AES_CTR) {
        return std::unexpected(std::format(
            "[{0:s}] Unsupported encryption cipher [{1:d}], only AES_CTR is supported",
            __FUNCTION__,
            static_cast<int>(aOptions.cipher)));
    }

    if (AESBlob::ValidateLength(aKey.getLength(), AESBlob::BlobUsage::Key) == false) {
        return std::unexpected(std::format(
            "[{0:s}] Unsupported key length [{1:d}]",
            __FUNCTION__,
            aKey.getLength()));
    }

    const std::size_t sMinimumPrefixLength = MinimumPrefixLength(
        aKey.getLength(),
        aOptions.authenticate);
    if (aOptions.prefixLength < sMinimumPrefixLength) {
        return std::unexpected(std::format(
            "[{0:s}] Prefix length [{1:d}] is too small, expected at least [{2:d}] bytes",
            __FUNCTION__,
            aOptions.prefixLength,
            sMinimumPrefixLength));
    }

    try {
        std::shared_ptr<AES_CTR_EncryptionProvider> sProvider(
            new AES_CTR_EncryptionProvider(aKey, aOptions));
        return sProvider;
    } catch (const std::exception& aException) {
        return std::unexpected(std::format(
            "[{0:s}] Failed to create encryption provider: [{1:s}]",
            __FUNCTION__,
            aException.what()));
    } catch (...) {
        return std::unexpected(std::format(
            "[{0:s}] Failed to create encryption provider: unknown exception",
            __FUNCTION__));
    }
}

std::size_t AES_CTR_EncryptionProvider::MinimumPrefixLength(
    const std::size_t aKeyLength,
    const bool aAuthenticate)
{
    return EncryptionHeaderFixedLength + aKeyLength +
        (aAuthenticate ? EncryptionHeaderHmacLength : 0);
}

std::uint32_t AES_CTR_EncryptionProvider::ComputeKeyId(const AESBlob& aKey)
{
    unsigned char sDigest[SHA256_DIGEST_LENGTH];

    SHA256(aKey.getBlob().data(), aKey.getLength(), sDigest);

    return (static_cast<std::uint32_t>(sDigest[0]) << 24) |
           (static_cast<std::uint32_t>(sDigest[1]) << 16) |
           (static_cast<std::uint32_t>(sDigest[2]) << 8) |
           (static_cast<std::uint32_t>(sDigest[3]));
}

const char* AES_CTR_EncryptionProvider::Name() const
{
    return AESEncryptionProviderName;
}

size_t AES_CTR_EncryptionProvider::GetPrefixLength() const
{
    return options_.prefixLength;
}

Status AES_CTR_EncryptionProvider::CreateNewPrefix(const std::string& aFName,
                                                   char* aPrefix,
                                                   size_t aPrefixLength) const
{
    spdlog::debug("[{0:s}] Create a Prefix to [{1:s}] file, [{2:d}] length",
                  __FUNCTION__,
                  aFName,
                  aPrefixLength);

    try {
        if (aPrefixLength != GetPrefixLength()) {
            return IOStatus::Corruption(std::format(
                "[{0:s}] Invalid prefix length [{1:d}] for [{2:s}] expected value [{3:d}]",
                __FUNCTION__,
                aPrefixLength,
                aFName,
                GetPrefixLength()));
        }

        Status sStatus = WriteEncryptionHeader(aPrefix, aPrefixLength);
        if (!sStatus.ok()) {
            return Status::CopyAppendMessage(sStatus, " in ", aFName);
        }

        return Status::OK();
    } catch (const std::exception& aException) {
        return Status::IOError(std::format(
            "[{0:s}] Failed to create encoding prefix in [{1:s}]: [{2:s}]",
            __FUNCTION__,
            aFName,
            aException.what()));
    } catch (...) {
        return Status::IOError(std::format(
            "[{0:s}] Failed to create encoding prefix in [{1:s}]: unknown exception",
            __FUNCTION__,
            aFName));
    }
}

Status AES_CTR_EncryptionProvider::CreateCipherStream(const std::string& aFName,
                                                      const EnvOptions& /* aOptions */,
                                                      Slice& aPrefix,
                                                      BlockAccessCipherStreamPtr_t* aResult)
{
    spdlog::debug("[{0:s}] Create new Cipher Stream to [{1:s}] file",
                  __FUNCTION__,
                  aFName);

    try {
        if (aResult == nullptr) {
            return Status::InvalidArgument(std::format(
                "[{0:s}] Result cipher stream pointer is null for [{1:s}]",
                __FUNCTION__,
                aFName));
        }

        //
        // Note: RocksDB `Encryption Provider` creates a separate `Cipher Stream`
        //       to every file in the Database; each file has its own key and IV
        //       stored (wrapped/authenticated) in the file's header
        FileEncryptionInfo sFileInfo;
        Status sStatus = ReadEncryptionHeader(aPrefix, sFileInfo);
        if (!sStatus.ok()) {
            return Status::CopyAppendMessage(sStatus, " in ", aFName);
        }

        AES_CTR_CipherStreamPtr_t sCipherStream;
        sStatus = NewAESCTRCipherStream(sFileInfo, sCipherStream);
        if (!sStatus.ok()) {
            return Status::CopyAppendMessage(sStatus, " in ", aFName);
        }

        *aResult = std::move(sCipherStream);
        return Status::OK();
    } catch (const std::exception& aException) {
        return Status::IOError(std::format(
            "[{0:s}] Failed to create cipher stream for [{1:s}]: [{2:s}]",
            __FUNCTION__,
            aFName,
            aException.what()));
    } catch (...) {
        return Status::IOError(std::format(
            "[{0:s}] Failed to create cipher stream for [{1:s}]: unknown exception",
            __FUNCTION__,
            aFName));
    }
}

Status AES_CTR_EncryptionProvider::AddCipher(const std::string& /* aDescriptor */,
                                             const char* /* aCipher */,
                                             size_t /* aLen */,
                                             bool /* aForWrite */)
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

Status AES_CTR_EncryptionProvider::EncryptFileKey(AESBlob& aFileKey,
                                                  const AESBlob& aWrapIV) const
{
    if (AESBlob::ValidateLength(aWrapIV.getLength(), AESBlob::BlobUsage::IV) == false) {
        return Status::InvalidArgument(std::format("[{0:s}] Unsupported key-wrap IV length [{1:d}]",
                                                   __FUNCTION__,
                                                   aWrapIV.getLength()));
    }

    const aes_ctr_detail::Counter128 sCounter = aes_ctr_detail::DecodeCounter(
        aWrapIV.getBlob().data());
    unsigned char* sBuffer = aFileKey.getBlobToUpdate().data();
    const size_t sKeyLength = aFileKey.getLength();

    return aes_ctr_detail::Cipher(
        key_,
        sCounter,
        0,
        sBuffer,
        sKeyLength,
        aes_ctr_detail::CipherDirection::Encrypt);
}

Status AES_CTR_EncryptionProvider::DecryptFileKey(AESBlob& aFileKey,
                                                  const AESBlob& aWrapIV) const
{
    if (AESBlob::ValidateLength(aWrapIV.getLength(), AESBlob::BlobUsage::IV) == false) {
        return Status::InvalidArgument(std::format("[{0:s}] Unsupported key-wrap IV length [{1:d}]",
                                                   __FUNCTION__,
                                                   aWrapIV.getLength()));
    }

    const aes_ctr_detail::Counter128 sCounter = aes_ctr_detail::DecodeCounter(
        aWrapIV.getBlob().data());
    unsigned char* sBuffer = aFileKey.getBlobToUpdate().data();
    const size_t sKeyLength = aFileKey.getLength();

    return aes_ctr_detail::Cipher(
        key_,
        sCounter,
        0,
        sBuffer,
        sKeyLength,
        aes_ctr_detail::CipherDirection::Decrypt);
}

Status AES_CTR_EncryptionProvider::ComputeHeaderHmac(
    const char* aHeader,
    const std::size_t aHeaderLength,
    AES_CTR_EncryptionProvider::HMACBody_t& aHmac) const
{
    if (aHeader == nullptr || aHeaderLength > options_.prefixLength) {
        return Status::InvalidArgument(std::format("[{0:s}] Invalid header buffer for HMAC",
                                                   __FUNCTION__));
    }

    unsigned int sHmacLength = 0;
    unsigned char sHmac[EVP_MAX_MD_SIZE];

    if (HMAC(EVP_sha256(),
             key_.getBlob().data(),
             static_cast<int>(key_.getLength()),
             reinterpret_cast<const unsigned char*>(aHeader),
             aHeaderLength,
             sHmac,
             &sHmacLength) == nullptr) {
        return Status::IOError(std::format("[{0:s}] Failed to compute header HMAC",
                                           __FUNCTION__));
    }

    if (sHmacLength != EncryptionHeaderHmacLength) {
        return Status::IOError(std::format("[{0:s}] Unexpected HMAC length [{1:d}], expected [{2:d}]",
                                           __FUNCTION__,
                                           sHmacLength,
                                           EncryptionHeaderHmacLength));
    }

    std::copy(sHmac, sHmac + sHmacLength, aHmac.begin());

    return Status::OK();
}

Status AES_CTR_EncryptionProvider::VerifyHeaderHmac(const Slice& aPrefix) const
{
    const std::size_t sHmacOffset = options_.prefixLength - EncryptionHeaderHmacLength;
    HMACBody_t sExpectedHmac;
    Status sStatus = ComputeHeaderHmac(aPrefix.data(),
                                       sHmacOffset,
                                       sExpectedHmac);
    if (!sStatus.ok()) {
        return sStatus;
    }

    const unsigned char* sStoredHmac = reinterpret_cast<const unsigned char*>(
        aPrefix.data() + sHmacOffset);

    if (CRYPTO_memcmp(sExpectedHmac.data(),
                      sStoredHmac,
                      EncryptionHeaderHmacLength) != 0) {
        return Status::Corruption(std::format("[{0:s}] Encryption header authentication failed",
                                              __FUNCTION__));
    }

    return Status::OK();
}

Status AES_CTR_EncryptionProvider::WriteEncryptionHeader(
    char* aPrefixBuf,
    const std::size_t aPrefixBufLength) const
{
    spdlog::debug("[{0:s}] Prepare new Encryption Header, [{1:d}] length",
                  __FUNCTION__,
                  aPrefixBufLength);

    if (aPrefixBuf == nullptr || aPrefixBufLength < options_.prefixLength) {
        return Status::InvalidArgument(std::format(
            "[{0:s}] Invalid prefix buffer length [{1:d}], expected at least [{2:d}]",
            __FUNCTION__,
            aPrefixBufLength,
            options_.prefixLength));
    }

    char* sPtr = aPrefixBuf;

    //
    // * Write the encryption header magic, version, flags and master key id
    std::memcpy(sPtr, EncryptionHeaderMagic, EncryptionHeaderMagicLength);
    sPtr += EncryptionHeaderMagicLength;

    *sPtr = static_cast<char>(EncryptionHeaderVersion);
    sPtr += 1;

    *sPtr = static_cast<char>(
        options_.authenticate ? EncryptionHeaderFlagAuthenticated : 0);
    sPtr += 1;

    aes_ctr_detail::WriteBigEndian32(keyId_, sPtr);
    sPtr += EncryptionHeaderKeyIdLength;

    //
    // * Generate a random key-wrap IV and write it in plain form
    AESBlob sWrapIV;
    Status sStatus = GenerateFileKey(EncryptionHeaderWrapIVLength, sWrapIV);
    if (!sStatus.ok()) {
        return sStatus;
    }

    *sPtr = static_cast<char>(sWrapIV.getLength());
    sPtr += sizeof(unsigned char);
    std::memcpy(sPtr, sWrapIV.getBlob().data(), sWrapIV.getLength());
    sPtr += sWrapIV.getLength();

    //
    // * Generate a file key and wrap it with the master key and the wrap IV
    AESBlob sFileKey;
    sStatus = GenerateFileKey(key_.getLength(), sFileKey);
    if (!sStatus.ok()) {
        return sStatus;
    }

    sStatus = EncryptFileKey(sFileKey, sWrapIV);
    if (!sStatus.ok()) {
        return sStatus;
    }

    *sPtr = static_cast<char>(sFileKey.getLength());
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
    // * Write the file IV (authenticated by the header HMAC when enabled)
    *sPtr = static_cast<char>(sFileIV.getLength());
    sPtr += sizeof(unsigned char);
    std::memcpy(sPtr, sFileIV.getBlob().data(), sFileIV.getLength());
    sPtr += sFileIV.getLength();

    const std::size_t sHeaderLength = options_.authenticate
        ? options_.prefixLength - EncryptionHeaderHmacLength
        : options_.prefixLength;

    //
    // * Zero the padding up to the HMAC/prefix end
    const std::size_t sWritten = static_cast<std::size_t>(sPtr - aPrefixBuf);
    if (sWritten > sHeaderLength) {
        return Status::Corruption(std::format(
            "[{0:s}] Encryption header fields exceed the configured prefix length [{1:d}]",
            __FUNCTION__,
            options_.prefixLength));
    }
    std::memset(sPtr, 0, sHeaderLength - sWritten);

    if (options_.authenticate) {
        //
        // * Authenticate the header with HMAC-SHA256
        HMACBody_t sHmac;
        sStatus = ComputeHeaderHmac(aPrefixBuf, sHeaderLength, sHmac);
        if (!sStatus.ok()) {
            return sStatus;
        }

        std::memcpy(aPrefixBuf + sHeaderLength,
                    sHmac.data(),
                    sHmac.size());
    }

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

Status AES_CTR_EncryptionProvider::ReadEncryptionHeader(
    const Slice& aPrefix,
    AES_CTR_EncryptionProvider::FileEncryptionInfo& aFileInfoData) const
{
    spdlog::debug("[{0:s}] Read Encryption Header, [{1:d}] length",
                  __FUNCTION__,
                  aPrefix.size());

    if (aPrefix.size() != options_.prefixLength) {
        return Status::Corruption(std::format(
            "[{0:s}] Encryption header has unexpected size, expected [{1:d}] bytes but got [{2:d}]",
            __FUNCTION__,
            options_.prefixLength,
            aPrefix.size()));
    }

    //
    // * Check the encryption header magic
    if (aPrefix.starts_with(Slice(EncryptionHeaderMagic,
                                  EncryptionHeaderMagicLength)) == false) {
        return Status::Corruption(std::format("[{0:s}] Invalid encryption header magic",
                                              __FUNCTION__));
    }

    //
    // * Check the format version
    const unsigned char sVersion = static_cast<unsigned char>(
        aPrefix[EncryptionHeaderVersionOffset]);
    if (sVersion != EncryptionHeaderVersion) {
        return Status::Corruption(std::format("[{0:s}] Unsupported encryption header version [{1:d}], "
                                              "expected [{2:d}]",
                                              __FUNCTION__,
                                              static_cast<unsigned int>(sVersion),
                                              static_cast<unsigned int>(EncryptionHeaderVersion)));
    }

    //
    // * Check the authentication flags before trusting any other field. An
    //   authenticated provider rejects unauthenticated headers (downgrade
    //   protection), while an unauthenticated provider only accepts headers
    //   without the flag and without an HMAC.
    const unsigned char sFlags = static_cast<unsigned char>(
        aPrefix[EncryptionHeaderFlagsOffset]);
    const unsigned char sExpectedFlags = options_.authenticate
        ? EncryptionHeaderFlagAuthenticated
        : 0;

    if (sFlags != sExpectedFlags) {
        return Status::Corruption(std::format(
            "[{0:s}] Unsupported encryption header flags [{1:d}], expected [{2:d}]",
            __FUNCTION__,
            static_cast<unsigned int>(sFlags),
            static_cast<unsigned int>(sExpectedFlags)));
    }

    if (options_.authenticate) {
        //
        // Note: the header is authenticated before any field is trusted/parsed,
        //       so a modified length or IV is rejected by the HMAC check
        Status sStatus = VerifyHeaderHmac(aPrefix);
        if (!sStatus.ok()) {
            return sStatus;
        }
    }

    //
    // * Check the master key id
    const std::uint32_t sKeyId = aes_ctr_detail::ReadBigEndian32(
        aPrefix.data() + EncryptionHeaderKeyIdOffset);
    if (sKeyId != keyId_) {
        return Status::Corruption(std::format("[{0:s}] Encryption header key id [{1:d}] "
                                              "does not match the master key id [{2:d}]",
                                              __FUNCTION__,
                                              sKeyId,
                                              keyId_));
    }

    const std::size_t sHeaderLength = options_.authenticate
        ? options_.prefixLength - EncryptionHeaderHmacLength
        : options_.prefixLength;
    const char* sPtr = aPrefix.data() + EncryptionHeaderWrapIVLengthOffset;
    std::size_t sRemaining = sHeaderLength - EncryptionHeaderWrapIVLengthOffset;

    //
    // * Read the key-wrap IV
    AESBlob sWrapIV;
    Status sStatus = ReadBlob(sPtr, sRemaining, AESBlob::BlobUsage::IV, sWrapIV);
    if (!sStatus.ok()) {
        return sStatus;
    }

    //
    // * Read the wrapped file key
    AESBlob sFileKey;
    sStatus = ReadBlob(sPtr, sRemaining, AESBlob::BlobUsage::Key, sFileKey);
    if (!sStatus.ok()) {
        return sStatus;
    }

    //
    // * Read the file IV
    AESBlob sFileIV;
    sStatus = ReadBlob(sPtr, sRemaining, AESBlob::BlobUsage::IV, sFileIV);
    if (!sStatus.ok()) {
        return sStatus;
    }

    //
    // * The rest of the header (up to the HMAC) is expected to be zeroed
    if (std::all_of(sPtr,
                    sPtr + sRemaining,
                    [](const char aValue) { return aValue == 0; }) == false) {
        return Status::Corruption(std::format("[{0:s}] Unexpected non-zero data "
                                              "in encryption header padding",
                                              __FUNCTION__));
    }

    //
    // Decrypt file key extracted; note it is done after the whole header
    // is successfully parsed and authenticated thus the output value is not
    // modified on failure
    sStatus = DecryptFileKey(sFileKey, sWrapIV);
    if (!sStatus.ok()) {
        return sStatus;
    }

    aFileInfoData.key_ = std::move(sFileKey);
    aFileInfoData.iv_ = std::move(sFileIV);

    return Status::OK();
}

Status AES_CTR_EncryptionProvider::NewAESCTRCipherStream(
    const AES_CTR_EncryptionProvider::FileEncryptionInfo& aFileInfo,
    AES_CTR_CipherStreamPtr_t& aResultStream) const
{
    //
    // Note: `CreateCipherStream()` must never let an exception escape into
    //       RocksDB, so the stream is validated and constructed defensively
    if (AESBlob::ValidateLength(aFileInfo.key_.getLength(), AESBlob::BlobUsage::Key) == false ||
        AESBlob::ValidateLength(aFileInfo.iv_.getLength(), AESBlob::BlobUsage::IV) == false) {
        return Status::Corruption(std::format("[{0:s}] Invalid file key [{1:d}] or IV [{2:d}] length",
                                              __FUNCTION__,
                                              aFileInfo.key_.getLength(),
                                              aFileInfo.iv_.getLength()));
    }

    try {
        auto sCipherStream = std::make_unique<AES_CTR_CipherStreamPtr_t::element_type>(
            aFileInfo.key_, aFileInfo.iv_);
        aResultStream = std::move(sCipherStream);
    } catch (const std::exception& aException) {
        return Status::IOError(std::format("[{0:s}] Failed to create cipher stream: [{1:s}]",
                                           __FUNCTION__,
                                           aException.what()));
    }

    return Status::OK();
}

} // namespace ROCKSDB_NAMESPACE
