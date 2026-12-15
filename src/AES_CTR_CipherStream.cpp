#include <bit>
#include "BaseTypes.h"
#include "AES_CTR_CipherStream.h"

namespace ROCKSDB_NAMESPACE
{
AES_CTR_CipherStream::AES_CTR_CipherStream(const AESBlob& aKey,
                                           const AESBlob& aIV)
    : key_(aKey),
      iv_(aIV),
      initialIVHigh_(GetBigEndian64(iv_.getBlob().data())),
      initialIVLow_(GetBigEndian64(iv_.getBlob().data() + sizeof(uint64_t)))
{
}

size_t AES_CTR_CipherStream::BlockSize()
{
    return BlockSizeValue();
}

Status AES_CTR_CipherStream::Encrypt(uint64_t aFileOffset,
                                     char* aData,
                                     size_t aDataSize)
{
    return Cipher(aFileOffset,
                  aData,
                  aDataSize,
                  EncryptType::Encrypt);
}

Status AES_CTR_CipherStream::Decrypt(uint64_t aFileOffset,
                                     char* aData,
                                     size_t aDataSize)
{
    return Cipher(aFileOffset,
                  aData,
                  aDataSize,
                  EncryptType::Decrypt);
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

uint64_t AES_CTR_CipherStream::GetBigEndian64(const unsigned char* aSrc)
{
    if constexpr (std::endian::native == std::endian::little) {
        return (static_cast<uint64_t>(aSrc[0]) << 56) +
            (static_cast<uint64_t>(aSrc[1]) << 48) +
            (static_cast<uint64_t>(aSrc[2]) << 40) +
            (static_cast<uint64_t>(aSrc[3]) << 32) +
            (static_cast<uint64_t>(aSrc[4]) << 24) +
            (static_cast<uint64_t>(aSrc[5]) << 16) +
            (static_cast<uint64_t>(aSrc[6]) << 8) +
            (static_cast<uint64_t>(aSrc[7]));
    } else if constexpr (std::endian::native == std::endian::big) {
        return *(reinterpret_cast<const uint64_t*>(aSrc));
    } else {
        //
        // TBD: ???
        return ~0;
    }
}

void AES_CTR_CipherStream::PutBigEndian64(const uint64_t aValue, unsigned char* aDst)
{
    if constexpr (std::endian::native == std::endian::little) {
        aDst[0] = static_cast<unsigned char>((aValue >> 56) & 0xff);
        aDst[1] = static_cast<unsigned char>((aValue >> 48) & 0xff);
        aDst[2] = static_cast<unsigned char>((aValue >> 40) & 0xff);
        aDst[3] = static_cast<unsigned char>((aValue >> 32) & 0xff);
        aDst[4] = static_cast<unsigned char>((aValue >> 24) & 0xff);
        aDst[5] = static_cast<unsigned char>((aValue >> 16) & 0xff);
        aDst[6] = static_cast<unsigned char>((aValue >> 8) & 0xff);
        aDst[7] = static_cast<unsigned char>(aValue & 0xff);
    } else if constexpr (std::endian::native == std::endian::big) {
        *(reinterpret_cast<uint64_t*>(aDst)) = aValue;
    } else {
        //
        // TBD (???)
    }
}

//
// Use OpenSSL EVP API with CTR mode to encrypt and decrypt
// data, instead of using the CTR implementation provided by
// BlockAccessCipherStream. Benefits:
//
// 1. The EVP API automatically figure out if AES-NI can be enabled.
// 2. Keep the data format consistent with OpenSSL (e.g. how IV is interpreted
//    as block counter).
//
// References for the openssl EVP API:
// * man page: https://www.openssl.org/docs/man1.1.1/man3/EVP_EncryptUpdate.html
// * SO answer for random access: https://stackoverflow.com/a/57147140/11014942
// * https://medium.com/@amit.kulkarni/encrypting-decrypting-a-file-using-openssl-evp-b26e0e4d28d4
Status AES_CTR_CipherStream::Cipher(const AESBlob& aKey,
                                    const uint64_t aInitialIVHigh,
                                    const uint64_t aInitialIVLow,
                                    const uint64_t aFileOffset,
                                    unsigned char* aData,
                                    const size_t aDataSize,
                                    const AES_CTR_CipherStream::EncryptType aEncryptType)
{
    ///// using EVP_CIPHER_CTX_ptr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    ///// EVP_CIPHER_CTX_ptr sCtx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);

    AESBlockCipher::EVP_CIPHER_CTX_ptr sCtx = AESBlockCipher::CreateEVPCipherCtxPtr();

    if (!sCtx) {
        return Status::IOError(std::format("[{0:s}] Failed to create cipher context",
                                           __FUNCTION__));
    }

    constexpr size_t sBlockSize = BlockSizeValue();

    uint64_t sBlockIndex = aFileOffset / sBlockSize;
    uint64_t sBlockOffset = aFileOffset % sBlockSize;

    //
    // In CTR mode, OpenSSL EVP API treat the IV as a 128-bit big-endien, and
    // increase it by 1 for each block.
    //
    // In case of unsigned integer overflow in c++, the result is moduloed by
    // range, means only the lowest bits of the result will be kept.
    // http://www.cplusplus.com/articles/DE18T05o/
    uint64_t sIVHigh = aInitialIVHigh;
    uint64_t sIVLow = aInitialIVLow + sBlockIndex;

    if (std::numeric_limits<uint64_t>::max() - sBlockIndex < aInitialIVLow) {
        sIVHigh++;
    }

    unsigned char sIV[sBlockSize];

    PutBigEndian64(sIVHigh, sIV);
    PutBigEndian64(sIVLow, sIV + sizeof(uint64_t));

    if (EVP_CipherInit(sCtx.get(),
                       GetEVPCipher(aKey),
                       aKey.getBlob().data(),
                       sIV,
                       utils::underlying_value(aEncryptType)) != 1) {
        return Status::IOError(std::format("[{0:s}] Failed to init cipher",
                                           __FUNCTION__));
    }
    //
    // Disable padding. After disabling padding, data size should always be
    // multiply of `sBlockSize`
    if (EVP_CIPHER_CTX_set_padding(sCtx.get(), 0) != 1) {
        return Status::IOError(std::format("[{0:s}] Failed to disable padding for cipher context",
                                           __FUNCTION__));
    }

    uint64_t sDataOffset = 0;
    size_t sRemainingDataSize = aDataSize;
    int sOutputSize = 0;
    unsigned char sPartialBlock[sBlockSize];

    //
    // In the following we assume `EVP_CipherUpdate` allows in and out buffer
    // to be the same, to save one memcpy. This is not specified in official man page.
    //
    // Handle partial block at the beginning. The partial block is copied to
    // buffer to fake a full block.
    if (sBlockOffset > 0) {
        size_t sPartialBlockSize = std::min<size_t>(sBlockSize - sBlockOffset,
                                                    sRemainingDataSize);

        std::memcpy(sPartialBlock + sBlockOffset,
                    aData,
                    sPartialBlockSize);

        if (EVP_CipherUpdate(sCtx.get(),
                             sPartialBlock,
                             &sOutputSize,
                             sPartialBlock,
                             static_cast<int>(sBlockSize)) != 1) {
            return Status::IOError(std::format("[{0:s}] Crypter failed for first block, offset [{1:d}]",
                                               __FUNCTION__,
                                               aFileOffset));
        }

        if (sOutputSize != static_cast<int>(sBlockSize)) {
            return Status::IOError(std::format("[{0:s}] Unexpected crypter output size for first block, "
                                               "expected [{1:d}] vs actual [{2:d}]",
                                               __FUNCTION__,
                                               sBlockSize,
                                               sOutputSize));
        }

        std::memcpy(aData,
                    sPartialBlock + sBlockOffset,
                    sPartialBlockSize);

        sDataOffset += sPartialBlockSize;
        sRemainingDataSize -= sPartialBlockSize;
    }

    //
    // Handle full blocks in the middle.
    if (sRemainingDataSize >= sBlockSize) {
        size_t sActualDataSize = sRemainingDataSize - sRemainingDataSize % sBlockSize;
        unsigned char* sFullBlocks = aData + sDataOffset;

        if (EVP_CipherUpdate(sCtx.get(),
                             sFullBlocks,
                             &sOutputSize,
                             sFullBlocks,
                             static_cast<int>(sActualDataSize)) != 1) {
            return Status::IOError(std::format("[{0:s}] Crypter failed at offset [{1:d}]",
                                               __FUNCTION__,
                                               aFileOffset + sDataOffset));
        }

        if (sOutputSize != static_cast<int>(sActualDataSize)) {
            return Status::IOError(std::format("[{0:s}] Unexpected crypter output size, "
                                               "expected [{1:d}] vs actual [{2:d}]",
                                               __FUNCTION__,
                                               sActualDataSize,
                                               sOutputSize));
        }

        sDataOffset += sActualDataSize;
        sRemainingDataSize -= sActualDataSize;
    }

    //
    // TBD: Can we remove the end partial block handling if handling a
    //      suitable adjusted partial block at the beginning and full
    //      blocks in the middle?
    //
    // Handle partial block at the end. The partial block is copied to
    // buffer to fake a full block.
    if (sRemainingDataSize > 0) {
        assert(sRemainingDataSize < sBlockSize);

        std::memcpy(sPartialBlock,
                    aData + sDataOffset,
                    sRemainingDataSize);

        if (EVP_CipherUpdate(sCtx.get(),
                             sPartialBlock,
                             &sOutputSize,
                             sPartialBlock,
                             static_cast<int>(sBlockSize)) != 1) {
            return Status::IOError(std::format("[{0:s}] Crypter failed for last block, "
                                               "offset [{1:d}]",
                                               __FUNCTION__,
                                               aFileOffset + sDataOffset));
        }
        if (sOutputSize != static_cast<int>(sBlockSize)) {
            return Status::IOError(std::format("[{0:s}] Unexpected crypter output size for last block, "
                                               "expected [{1:d}] vs actual [{2:d}]",
                                               __FUNCTION__,
                                               sBlockSize,
                                               sOutputSize));
        }

        std::memcpy(aData + sDataOffset,
                    sPartialBlock,
                    sRemainingDataSize);
    }

    //
    // Since padding is disabled, and the cipher flow always passes
    // a multiply of block size data while each EVP_CipherUpdate,
    // there is no need to call EVP_CipherFinal_ex to finish the
    // last block cipher. Reference to the implement of `EVP_CipherFinal_ex`:
    // https://github.com/openssl/openssl/blob/OpenSSL_1_1_1-stable/crypto/evp/evp_enc.c#L219
    return Status::OK();
}

const EVP_CIPHER* AES_CTR_CipherStream::GetEVPCipher(const AESBlob& aKey)
{
    switch (aKey.getLength())
    {
    case 16:
        return reinterpret_cast<const EVP_CIPHER*>(EVP_aes_128_ctr());
    case 24:
        return reinterpret_cast<const EVP_CIPHER*>(EVP_aes_192_ctr());
    case 32:
        return reinterpret_cast<const EVP_CIPHER*>(EVP_aes_256_ctr());
    }

    return nullptr;
}

Status AES_CTR_CipherStream::Cipher(const uint64_t aFileOffset,
                                    char* aData,
                                    const size_t aDataSize,
                                    const AES_CTR_CipherStream::EncryptType aEncryptType) const
{
    return Cipher(key_,
                  initialIVHigh_,
                  initialIVLow_,
                  aFileOffset,
                  reinterpret_cast<unsigned char*>(aData),
                  aDataSize,
                  aEncryptType);
}

} // namespace ROCKSDB_NAMESPACE
