#include <openssl/err.h>
#include <rocksdb/status.h>
#include "AESBlockCipher.h"

namespace ROCKSDB_NAMESPACE
{
AESBlockCipher::AESBlockCipher(const AESBlob& aKey, const AESBlob& aIV)
    : key_(aKey),
      iv_(aIV),
      cipherEncryptCtx_(CreateEVPCipherCtxPtr()),
      cipherDecryptCtx_(CreateEVPCipherCtxPtr())
{
    if (AESBlob::ValidateLength(key_.getLength(), AESBlob::BlobUsage::Key) == false) {
        throw std::invalid_argument(std::format("[{0:s}] Unsupported key length [{1:d}]",
                                                __FUNCTION__,
                                                key_.getLength()));
    }

    if (AESBlob::ValidateLength(iv_.getLength(), AESBlob::BlobUsage::IV) == false) {
        throw std::invalid_argument(std::format("[{0:s}] Unsupported IV length [{1:d}]",
                                                __FUNCTION__,
                                                iv_.getLength()));
    }

    if (!cipherEncryptCtx_) {
        throw std::runtime_error(std::format("[{0:s}] Failed to create encrypt cipher context",
                                             __FUNCTION__));
    }

    if (!cipherDecryptCtx_) {
        throw std::runtime_error(std::format("[{0:s}] Failed to create decrypt cipher context",
                                             __FUNCTION__));
    }

    if (EVP_EncryptInit_ex(cipherEncryptCtx_.get(),
                           GetEVPCipher(key_),
                           nullptr,
                           key_.getBlob().data(),
                           iv_.getBlob().data()) != 1) {
        throw std::runtime_error(handleError(__FUNCTION__));
    }

    if (EVP_DecryptInit_ex(cipherDecryptCtx_.get(),
                           GetEVPCipher(key_),
                           nullptr,
                           key_.getBlob().data(),
                           iv_.getBlob().data()) != 1) {
        throw std::runtime_error(handleError(__FUNCTION__));
    }
}

AESBlockCipher::EVP_CIPHER_CTX_ptr AESBlockCipher::CreateEVPCipherCtxPtr()
{
    return EVP_CIPHER_CTX_ptr(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
}
const EVP_CIPHER* AESBlockCipher::GetEVPCipher(const AESBlob& aKey)
{
    switch (aKey.getLength())
    {
    case 16:
        return EVP_aes_128_ctr();
    case 24:
        return EVP_aes_192_ctr();
    case 32:
        return EVP_aes_256_ctr();
    }

    return nullptr;
}

std::string AESBlockCipher::handleError(const char* aFunction)
{
    unsigned long sErrCode = ERR_get_error();
    if (sErrCode != 0) {
        char sErrMessage[120];
        ERR_error_string_n(sErrCode, sErrMessage, sizeof(sErrMessage));
        return std::format("[{0:s}] OpenSSL error: [{1:s}]",
                           aFunction,
                           sErrMessage);
    }
    return std::format("[{0:s}] Unknown error occurred in OpenSSL",
                       aFunction);
}

const char* AESBlockCipher::Name() const
{
    return AESBlockCipherName;
}

size_t AESBlockCipher::BlockSize() {
    return BlockSizeValue();
}

Status AESBlockCipher::Encrypt(char* aData)
{
    const int sBlockSize = static_cast<int>(BlockSize());
    unsigned char* sData = const_cast<unsigned char*>(reinterpret_cast<const unsigned char*>(aData));
    int sResLen = 0;

    if (EVP_EncryptUpdate(cipherEncryptCtx_.get(),
                          sData,
                          &sResLen,
                          sData,
                          sBlockSize) != 1) {
        return Status::IOError(handleError(__FUNCTION__));
    }
    if (sResLen != sBlockSize) {
        return Status::IOError(std::format("[{0:s}] Unexpected resulting block size, "
                                           "passed [{1:d}], processed [{2:d}]",
                                           __FUNCTION__,
                                           sBlockSize,
                                           sResLen));
    }
    return Status::OK();
}

Status AESBlockCipher::Decrypt(char* aData)
{
    const int sBlockSize = static_cast<int>(BlockSize());
    unsigned char* sData = const_cast<unsigned char*>(reinterpret_cast<const unsigned char*>(aData));
    int sResLen = 0;

    if (EVP_DecryptUpdate(cipherDecryptCtx_.get(),
                          sData,
                          &sResLen,
                          sData,
                          sBlockSize) != 1) {
        return Status::IOError(handleError(__FUNCTION__));
    }
    if (sResLen != sBlockSize) {
        return Status::IOError(std::format("[{0:s}] Unexpected resulting block size, "
                                           "passed [{1:d}], processed [{2:d}]",
                                           __FUNCTION__,
                                           sBlockSize,
                                           sResLen));
    }
    return Status::OK();
}

} //  namespace ROCKSDB_NAMESPACE
