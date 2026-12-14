#pragma once

#include <memory>
#include <string>
#include <array>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <format>
#include <stdexcept>
#include <rocksdb/env_encryption.h>
#include <rocksdb/status.h>
#include <openssl/evp.h>
#include <openssl/aes.h>

namespace ROCKSDB_NAMESPACE {

class AESBlob
{
public:
    //
    // Note: AES algorithm supports the keys of following sizes:
    //       * 16 bytes / 128 bits
    //       * 24 bytes / 192 bits
    //       * 32 bytes / 256 bits
    //       Thus `length_` below can be 16/24/32 for a key blob
    //
    // Note: in this project the IV is the 128-bit initial CTR counter block
    //       (see AES_CTR_CipherStream), thus only `AESMaxIVLength` (16 bytes)
    //       is supported for an IV blob; 96-bit (12 bytes) IVs are not
    //       supported
    //
    static constexpr std::size_t AESMaxBlobSize = 32;
    static constexpr std::size_t AESMaxIVLength = 16;

    using AESBlobBody_t = std::array<unsigned char, AESMaxBlobSize>;

    //
    // Note: describes the intended usage of a blob; keys and IVs have
    //       different sets of supported lengths
    enum class BlobUsage: int
    {
        Key = 0,
        IV = 1
    };

    static bool ValidateLength(const std::size_t aLength,
                               const BlobUsage aUsage)
    {
        switch (aUsage)
        {
        case BlobUsage::Key:
            return (aLength == 16 || aLength == 24 || aLength == 32);
        case BlobUsage::IV:
            return (aLength == AESMaxIVLength);
        }

        return false;
    }

    //
    // Note: non-throwing construction; returns `false` if the length passed is
    //       not supported for the usage requested (and leaves `aResult`
    //       untouched in this case)
    static bool TryCreate(const void* aData,
                          const std::size_t aLength,
                          const BlobUsage aUsage,
                          AESBlob& aResult)
    {
        if (aData == nullptr) {
            return false;
        }

        if (ValidateLength(aLength, aUsage) == false) {
            return false;
        }

        const unsigned char* sData = static_cast<const unsigned char*>(aData);

        std::copy(sData, sData + aLength, aResult.body_.begin());
        std::fill(aResult.body_.begin() + aLength, aResult.body_.end(), 0);
        aResult.length_ = aLength;

        return true;
    }

    //
    // Note: non-throwing construction of a blob with any supported usage
    //       (the blob itself does not carry the usage information)
    static bool TryCreate(const void* aData,
                          const std::size_t aLength,
                          AESBlob& aResult)
    {
        return TryCreate(aData, aLength, BlobUsage::Key, aResult) ||
               TryCreate(aData, aLength, BlobUsage::IV, aResult);
    }

    inline AESBlob(const std::string& aStrValue)
    {
        if (TryCreate(aStrValue.data(), aStrValue.size(), *this) == false) {
            throw std::runtime_error(std::format("[{0:s}] improper/unsupported blob length [{1:d}]",
                                                 __FUNCTION__,
                                                 aStrValue.size()));
        }
    }

    inline AESBlob(const AESBlobBody_t& aData, const std::size_t aDataLength)
    {
        if (TryCreate(aData.data(), aDataLength, *this) == false) {
            throw std::runtime_error(std::format("[{0:s}] improper/unsupported blob length [{1:d}]",
                                                 __FUNCTION__,
                                                 aDataLength));
        }
    }

    inline AESBlob(const unsigned char* aData, const std::size_t aDataLength)
    {
        if (TryCreate(aData, aDataLength, *this) == false) {
            throw std::runtime_error(std::format("[{0:s}] improper/unsupported blob length [{1:d}]",
                                                 __FUNCTION__,
                                                 aDataLength));
        }
    }

    AESBlob() = default;
    AESBlob(const AESBlob&) = default;
    AESBlob(AESBlob&&) = default;
    AESBlob& operator=(const AESBlob&) = default;
    AESBlob& operator=(AESBlob&&) = default;

    inline void reset()
    {
        std::memset(body_.data(), 0, body_.size());
        length_ = 0;
    }

    inline bool empty() const
    {
        return length_ == 0;
    }

    inline const AESBlobBody_t& getBlob() const
    {
        return body_;
    }

    inline AESBlobBody_t& getBlobToUpdate()
    {
        return body_;
    }

    inline std::size_t getLength() const
    {
        return length_;
    }

    inline void setLength(const std::size_t aValue)
    {
        length_ = aValue;
    }

private:

    AESBlobBody_t body_{};
    std::size_t length_ = 0;
};


// AESBlockCipher: base class for block encryption/decryption
class AESBlockCipher: public BlockCipher
{
public:
    using EVP_CIPHER_CTX_ptr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

    static EVP_CIPHER_CTX_ptr CreateEVPCipherCtxPtr();
    static const EVP_CIPHER* GetEVPCipher(const AESBlob& aKey);
    static std::string handleError(const char* aFunction);

    static constexpr std::size_t BlockSizeValue()
    {
        return AES_BLOCK_SIZE;
    }

    AESBlockCipher(const AESBlob& aKey, const AESBlob& aIV);
    ~AESBlockCipher() override = default;

    const char* Name() const override;
    size_t BlockSize() override;
    Status Encrypt(char* aData) override;
    Status Decrypt(char* aData) override;

private:

    static constexpr char AESBlockCipherName[] = "AESBlockCipher";

    AESBlob key_;
    AESBlob iv_;
    int totalEncryptedLen_;
    int totalDecryptedLen_;
    EVP_CIPHER_CTX_ptr cipherEncryptCtx_;
    EVP_CIPHER_CTX_ptr cipherDecryptCtx_;
};

using AESBlockCipherSptr_t = std::shared_ptr<AESBlockCipher>;

}  // namespace ROCKSDB_NAMESPACE
