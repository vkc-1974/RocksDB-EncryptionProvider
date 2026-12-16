#include <algorithm>
#include <cassert>
#include <cstring>
#include <format>
#include <limits>
#include "AES_CTR_Internal.h"

namespace ROCKSDB_NAMESPACE
{
namespace aes_ctr_detail
{

std::uint64_t ReadBigEndian64(const unsigned char* aSrc)
{
    std::uint64_t sValue = 0;

    for (std::size_t sIdx = 0; sIdx < sizeof(std::uint64_t); ++sIdx) {
        sValue = (sValue << 8) | static_cast<std::uint64_t>(aSrc[sIdx]);
    }

    return sValue;
}

void WriteBigEndian64(std::uint64_t aValue, unsigned char* aDst)
{
    for (std::size_t sIdx = 0; sIdx < sizeof(std::uint64_t); ++sIdx) {
        aDst[sizeof(std::uint64_t) - 1 - sIdx] = static_cast<unsigned char>(aValue & 0xFFu);
        aValue >>= 8;
    }
}

std::uint32_t ReadBigEndian32(const char* aSrc)
{
    std::uint32_t sValue = 0;

    for (std::size_t sIdx = 0; sIdx < sizeof(std::uint32_t); ++sIdx) {
        sValue = (sValue << 8) | static_cast<std::uint32_t>(
            static_cast<unsigned char>(aSrc[sIdx]));
    }

    return sValue;
}

void WriteBigEndian32(const std::uint32_t aValue, char* aDst)
{
    for (std::size_t sIdx = 0; sIdx < sizeof(std::uint32_t); ++sIdx) {
        const std::size_t sShift = 8 * (sizeof(std::uint32_t) - 1 - sIdx);
        aDst[sIdx] = static_cast<char>((aValue >> sShift) & 0xFFu);
    }
}

Counter128 DecodeCounter(const unsigned char* aIV)
{
    return Counter128{
        .high = ReadBigEndian64(aIV),
        .low = ReadBigEndian64(aIV + sizeof(std::uint64_t))
    };
}

void EncodeCounter(const Counter128 aCounter, unsigned char* aOut)
{
    WriteBigEndian64(aCounter.high, aOut);
    WriteBigEndian64(aCounter.low, aOut + sizeof(std::uint64_t));
}

Counter128 AddBlocks(Counter128 aCounter, const std::uint64_t aBlockIndex)
{
    const std::uint64_t sPreviousLow = aCounter.low;
    aCounter.low += aBlockIndex;

    //
    // Note: unsigned overflow is well-defined modulo 2^64, so `low` wrapped iff
    //       the sum is smaller than either operand. A wrapped low half adds the
    //       carry to `high`; an overflow of `high` wraps the whole 128-bit
    //       counter modulo 2^128, matching OpenSSL CTR counter arithmetic.
    if (aCounter.low < sPreviousLow) {
        ++aCounter.high;
    }

    return aCounter;
}

Status Cipher(const AESBlob& aKey,
              const Counter128 aInitialCounter,
              const std::uint64_t aFileOffset,
              unsigned char* aData,
              const std::size_t aDataSize,
              const CipherDirection aDirection)
{
    if (aDataSize == 0) {
        return Status::OK();
    }

    if (aData == nullptr) {
        return Status::InvalidArgument(std::format("[{0:s}] Data buffer is null",
                                                   __FUNCTION__));
    }

    const EVP_CIPHER* sCipher = AESBlockCipher::GetEVPCipher(aKey);
    if (sCipher == nullptr) {
        return Status::InvalidArgument(std::format("[{0:s}] Unsupported key length [{1:d}]",
                                                   __FUNCTION__,
                                                   aKey.getLength()));
    }

    AESBlockCipher::EVP_CIPHER_CTX_ptr sCtx = AESBlockCipher::CreateEVPCipherCtxPtr();
    if (!sCtx) {
        return Status::IOError(std::format("[{0:s}] Failed to create cipher context",
                                           __FUNCTION__));
    }

    constexpr std::size_t sBlockSize = AESBlockCipher::BlockSizeValue();
    const std::uint64_t sBlockIndex = aFileOffset / sBlockSize;
    const std::uint64_t sBlockOffset = aFileOffset % sBlockSize;

    const Counter128 sCounter = AddBlocks(aInitialCounter, sBlockIndex);
    unsigned char sIV[sBlockSize];
    EncodeCounter(sCounter, sIV);

    const int sEncryptFlag = (aDirection == CipherDirection::Encrypt) ? 1 : 0;

    if (EVP_CipherInit(sCtx.get(),
                       sCipher,
                       aKey.getBlob().data(),
                       sIV,
                       sEncryptFlag) != 1) {
        return Status::IOError(std::format("[{0:s}] Failed to init cipher",
                                           __FUNCTION__));
    }

    //
    // Disable padding. After disabling padding, data size should always be a
    // multiple of `sBlockSize`.
    if (EVP_CIPHER_CTX_set_padding(sCtx.get(), 0) != 1) {
        return Status::IOError(std::format("[{0:s}] Failed to disable padding for cipher context",
                                           __FUNCTION__));
    }

    std::uint64_t sDataOffset = 0;
    std::size_t sRemainingDataSize = aDataSize;
    int sOutputSize = 0;

    //
    // Note: the partial block buffer is zero-initialised because a partial
    //       block only fills some of its bytes while the whole block is passed
    //       to OpenSSL (CTR output for untouched bytes is simply discarded)
    unsigned char sPartialBlock[sBlockSize] = {};

    //
    // In the following we assume `EVP_CipherUpdate` allows in and out buffer
    // to be the same, to save one memcpy. This is not specified in official man page.
    //
    // Handle partial block at the beginning. The partial block is copied to
    // buffer to fake a full block.
    if (sBlockOffset > 0) {
        const std::size_t sPartialBlockSize = std::min<std::size_t>(
            sBlockSize - sBlockOffset,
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
    // Handle full blocks in the middle. OpenSSL accepts an `int` length, so
    // the data is processed in chunks which fit into `int` and keep block
    // alignment (a buffer larger than `INT_MAX` is handled correctly).
    if (sRemainingDataSize >= sBlockSize) {
        std::size_t sActualDataSize = sRemainingDataSize - sRemainingDataSize % sBlockSize;
        constexpr std::size_t sMaxIntValue =
            static_cast<std::size_t>(std::numeric_limits<int>::max());
        constexpr std::size_t sMaxChunkSize = sMaxIntValue - (sMaxIntValue % sBlockSize);

        while (sActualDataSize > 0) {
            const std::size_t sChunkSize = std::min(sActualDataSize, sMaxChunkSize);
            unsigned char* sFullBlocks = aData + sDataOffset;

            if (EVP_CipherUpdate(sCtx.get(),
                                 sFullBlocks,
                                 &sOutputSize,
                                 sFullBlocks,
                                 static_cast<int>(sChunkSize)) != 1) {
                return Status::IOError(std::format("[{0:s}] Crypter failed at offset [{1:d}]",
                                                   __FUNCTION__,
                                                   aFileOffset + sDataOffset));
            }

            if (sOutputSize < 0 || static_cast<std::size_t>(sOutputSize) != sChunkSize) {
                return Status::IOError(std::format("[{0:s}] Unexpected crypter output size, "
                                                   "expected [{1:d}] vs actual [{2:d}]",
                                                   __FUNCTION__,
                                                   sChunkSize,
                                                   sOutputSize));
            }

            sDataOffset += sChunkSize;
            sRemainingDataSize -= sChunkSize;
            sActualDataSize -= sChunkSize;
        }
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
    // a multiple of block size data while each EVP_CipherUpdate,
    // there is no need to call EVP_CipherFinal_ex to finish the
    // last block cipher. Reference to the implement of `EVP_CipherFinal_ex`:
    // https://github.com/openssl/openssl/blob/OpenSSL_1_1_1-stable/crypto/evp/evp_enc.c#L219
    return Status::OK();
}

} // namespace aes_ctr_detail
} // namespace ROCKSDB_NAMESPACE
