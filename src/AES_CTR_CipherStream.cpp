#include <format>
#include <stdexcept>
#include "AES_CTR_CipherStream.h"
#include "AES_CTR_Internal.h"

namespace ROCKSDB_NAMESPACE
{
AES_CTR_CipherStream::AES_CTR_CipherStream(const AESBlob& aKey,
                                           const AESBlob& aIV)
    : key_(aKey),
      iv_(aIV)
{
    //
    // Note: `AESBlob` does not remember whether it holds a key or an IV, and
    //       the cipher always reads 16 bytes as the counter block, so both
    //       lengths are validated before interpreting the IV bytes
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

    initialIVHigh_ = aes_ctr_detail::ReadBigEndian64(iv_.getBlob().data());
    initialIVLow_ = aes_ctr_detail::ReadBigEndian64(iv_.getBlob().data() +
                                                    sizeof(std::uint64_t));
}

size_t AES_CTR_CipherStream::BlockSize()
{
    return AESBlockCipher::BlockSizeValue();
}

Status AES_CTR_CipherStream::Encrypt(const uint64_t aFileOffset,
                                     char* aData,
                                     const size_t aDataSize)
{
    return Cipher(aFileOffset,
                  aData,
                  aDataSize,
                  true);
}

Status AES_CTR_CipherStream::Decrypt(const uint64_t aFileOffset,
                                     char* aData,
                                     const size_t aDataSize)
{
    return Cipher(aFileOffset,
                  aData,
                  aDataSize,
                  false);
}

void AES_CTR_CipherStream::AllocateScratch(std::string& aScratch)
{
    aScratch.resize(BlockSize());
}

Status AES_CTR_CipherStream::EncryptBlock(uint64_t /* aBlockIndex */,
                                          char* /* aData */,
                                          char* /* aScratch */)
{
    return Status::NotSupported(std::format("{} cannot be called",
                                            __FUNCTION__));
}

Status AES_CTR_CipherStream::DecryptBlock(uint64_t /* aBlockIndex */,
                                          char* /* aData */,
                                          char* /* aScratch */)
{
    return Status::NotSupported(std::format("{} cannot be called",
                                            __FUNCTION__));
}

Status AES_CTR_CipherStream::Cipher(const std::uint64_t aFileOffset,
                                    char* aData,
                                    const size_t aDataSize,
                                    const bool aEncrypt) const
{
    return aes_ctr_detail::Cipher(
        key_,
        aes_ctr_detail::Counter128{
            .high = initialIVHigh_,
            .low = initialIVLow_
        },
        aFileOffset,
        reinterpret_cast<unsigned char*>(aData),
        aDataSize,
        aEncrypt ? aes_ctr_detail::CipherDirection::Encrypt
                 : aes_ctr_detail::CipherDirection::Decrypt);
}

} // namespace ROCKSDB_NAMESPACE
