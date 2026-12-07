#pragma once

#include <cstdlib>
#include <rocksdb/env_encryption.h>
#include <rocksdb/status.h>
#include <openssl/evp.h>
#include <openssl/aes.h>
#include "AESBlockCipher.h"

namespace ROCKSDB_NAMESPACE
{
class AES_CTR_EncryptionProvider;

//
// AES_CTR_CipherStream: implementation of BlockAccessCipherStream to works
// with file streams
class AES_CTR_CipherStream: public BlockAccessCipherStream
{
public:
    using BlockCipherSptr_t = std::shared_ptr<BlockCipher>;

    explicit AES_CTR_CipherStream(const AESBlob& aKey,
                                  const AESBlob& aIV);

    size_t BlockSize() override;
    Status Encrypt(uint64_t aFileOffset, char* aData, size_t aDataSize) override;
    Status Decrypt(uint64_t aFileOffset, char* aData, size_t aDataSize) override;

protected:
    //
    // Following methods required by BlockAccessCipherStream are unused
    void AllocateScratch(std::string& aScratch) override;
    Status EncryptBlock(uint64_t aBlockIndex, char* aData, char* aScratch) override;
    Status DecryptBlock(uint64_t aBlockIndex, char* aData, char* aScratch) override;

private:

    enum class EncryptType: int
    {
        Decrypt = 0,
        Encrypt = 1
    };

    static constexpr size_t BlockSizeValue()
    {
        return AES_BLOCK_SIZE;
    }
    static uint64_t GetBigEndian64(const unsigned char* aSrc);
    static void PutBigEndian64(const uint64_t aValue, unsigned char* aDst);
    static Status Cipher(const AESBlob& aKey,
                         const uint64_t aInitialIVHigh,
                         const uint64_t aInitialIVLow,
                         const uint64_t aFileOffset,
                         unsigned char* aData,
                         const size_t aDataSize,
                         const EncryptType aEncryptType);

    static const EVP_CIPHER* GetEVPCipher(const AESBlob& aKey);
    ///// static std::string GetOpenSSLErrors();

    Status Cipher(const uint64_t aFileOffset,
                  char* aData,
                  const size_t aDataSize,
                  const EncryptType aEncryptType) const;

    AESBlob key_;
    AESBlob iv_;
    const uint64_t initialIVHigh_;
    const uint64_t initialIVLow_;

    friend class AES_CTR_EncryptionProvider;
};

using BlockAccessCipherStreamPtr_t = std::unique_ptr<BlockAccessCipherStream>;
using AES_CTR_CipherStreamPtr_t = std::unique_ptr<AES_CTR_CipherStream>;
using AES_CTR_CipherStreamSptr_t = std::shared_ptr<AES_CTR_CipherStream>;

} //  namespase ROCKSDB_NAMESPACE
