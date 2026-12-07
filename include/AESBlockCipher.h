#pragma once

#include <memory>
#include <string>
#include <array>
#include <cstdlib>
#include <rocksdb/env_encryption.h>
#include <rocksdb/status.h>
#include <openssl/evp.h>
#include <openssl/aes.h>

namespace ROCKSDB_NAMESPACE {

class AESBlob
{
public:
    //
    // Note: AES algorithm supports the blocks/keys of
    //       following sizes:
    //       * 16 bytes / 128 bits
    //       * 24 bytes / 192 bits
    //       * 32 bytes / 256 bits
    //       Thus `length_` below can be 16/24/32
    //
    // Note: AES algorithm supports Initialization Vectors (IV) of
    //       following sizes:
    //       * 12 bytes /  96 bits
    //       * 16 bytes / 128 bits
    //       Thus `length_` below can be 16/24/32
    static constexpr std::size_t AESMaxBlobSize = 32;
    static constexpr std::size_t AESMaxIVLength = 16;

    using AESBlobBody_t = std::array<unsigned char, AESMaxBlobSize>;

    static bool ValidateKeyLength(const std::size_t aKeyLength)
    {
        return (aKeyLength == 16 || aKeyLength == 24 || aKeyLength == 32);
    }

    static bool ValidateVILength(const std::size_t aVILength)
    {
        return (aVILength == 12 || aVILength == 16);
    }

    inline AESBlob(const std::string& aStrValue)
    {
        const unsigned char* sData = reinterpret_cast<const unsigned char*>(aStrValue.data());
        const std::size_t sDataLength = aStrValue.size();

        if (ValidateKeyLength(sDataLength) || ValidateVILength(sDataLength)) {
            std::copy(aStrValue.cbegin(), aStrValue.cend(), body_.begin());
            length_ = sDataLength;
        } else {
            throw std::runtime_error(std::format("[{0:s}] improper/unsupported blob length [{1:d}]",
                                                 __FUNCTION__,
                                                 sDataLength));
        }
    }

    inline AESBlob(const AESBlobBody_t& aData, const std::size_t aDataLength)
    {
        if (ValidateKeyLength(aDataLength) || ValidateVILength(aDataLength)) {
            std::copy(aData.cbegin(), aData.cend(), body_.begin());
            length_ = aDataLength;
        } else {
            throw std::runtime_error(std::format("[{0:s}] improper/unsupported blob length [{1:d}]",
                                                 __FUNCTION__,
                                                 aDataLength));
        }
    }

    inline AESBlob(const unsigned char* aData, const std::size_t aDataLength)
    {
        assert(aData != nullptr);

        if (ValidateKeyLength(aDataLength) || ValidateVILength(aDataLength)) {
            std::copy(aData, aData + aDataLength, body_.begin());
            length_ = aDataLength;
        } else {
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

    AESBlobBody_t body_;
    std::size_t length_;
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
