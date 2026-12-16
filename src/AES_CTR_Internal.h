#pragma once

#include <cstddef>
#include <cstdint>
#include <rocksdb/status.h>
#include "AESBlockCipher.h"

/**
 * @file AES_CTR_Internal.h
 * @brief Internal AES-CTR helpers shared by the cipher stream and the
 *        encryption provider.
 *
 * This header is an implementation detail of `rocksdb-ep` and is not part of
 * the public API. It isolates the 128-bit big-endian counter arithmetic so it
 * can be covered by dedicated unit tests.
 */

namespace ROCKSDB_NAMESPACE
{
namespace aes_ctr_detail
{

/**
 * @brief AES-CTR 128-bit counter split into two 64-bit big-endian halves.
 */
struct Counter128
{
    /// @brief High 64 bits of the counter.
    std::uint64_t high = 0;

    /// @brief Low 64 bits of the counter.
    std::uint64_t low = 0;
};

/**
 * @brief Decodes a big-endian 64-bit integer.
 *
 * Uses explicit byte operations, so the result does not depend on host
 * endianness or alignment.
 *
 * @param[in] aSrc Pointer to 8 bytes.
 *
 * @return Decoded value.
 */
std::uint64_t ReadBigEndian64(const unsigned char* aSrc);

/**
 * @brief Encodes a 64-bit integer in big-endian order.
 *
 * @param[in]  aValue Value to encode.
 * @param[out] aDst   Pointer to 8 destination bytes.
 */
void WriteBigEndian64(std::uint64_t aValue, unsigned char* aDst);

/**
 * @brief Decodes a big-endian 32-bit integer.
 *
 * @param[in] aSrc Pointer to 4 bytes.
 *
 * @return Decoded value.
 */
std::uint32_t ReadBigEndian32(const char* aSrc);

/**
 * @brief Encodes a 32-bit integer in big-endian order.
 *
 * @param[in]  aValue Value to encode.
 * @param[out] aDst   Pointer to 4 destination bytes.
 */
void WriteBigEndian32(std::uint32_t aValue, char* aDst);

/**
 * @brief Decodes a 16-byte IV into a 128-bit counter.
 *
 * The first 8 bytes are the high half, the next 8 bytes are the low half.
 *
 * @param[in] aIV Pointer to 16 big-endian counter bytes.
 *
 * @return Decoded counter.
 */
Counter128 DecodeCounter(const unsigned char* aIV);

/**
 * @brief Encodes a 128-bit counter as 16 big-endian bytes.
 *
 * @param[in]  aCounter Counter to encode.
 * @param[out] aOut     Pointer to 16 destination bytes.
 */
void EncodeCounter(Counter128 aCounter, unsigned char* aOut);

/**
 * @brief Adds a block index to a 128-bit counter.
 *
 * Addition is performed modulo 2^128 with an explicit carry from the low half
 * into the high half, matching OpenSSL's big-endian CTR counter.
 *
 * @param[in] aCounter    Initial counter.
 * @param[in] aBlockIndex Number of AES blocks to add.
 *
 * @return Updated counter (wraps modulo 2^128).
 */
Counter128 AddBlocks(Counter128 aCounter, std::uint64_t aBlockIndex);

/**
 * @brief Direction of a cipher operation.
 */
enum class CipherDirection : int
{
    Decrypt = 0, /**< Decryption (`EVP_CipherInit` `enc` == 0). */
    Encrypt = 1  /**< Encryption (`EVP_CipherInit` `enc` == 1). */
};

/**
 * @brief Encrypts or decrypts a buffer with AES-CTR at a file offset.
 *
 * The per-call counter is `AddBlocks(aInitialCounter, aFileOffset / 16)`;
 * bytes before `aFileOffset % 16` in the first block are skipped. Buffers are
 * processed in chunks that fit OpenSSL's `int` length parameter.
 *
 * @param[in]     aKey            AES key (16/24/32 bytes).
 * @param[in]     aInitialCounter Initial 128-bit counter.
 * @param[in]     aFileOffset     Offset of @p aData in the stream.
 * @param[in,out] aData           Data buffer.
 * @param[in]     aDataSize       Number of bytes in @p aData.
 * @param[in]     aDirection      Encryption or decryption direction.
 *
 * @return `Status::OK()` on success, `Status::InvalidArgument()` for an
 *         unsupported key length or null data, or an error `Status` on an
 *         OpenSSL failure.
 */
Status Cipher(const AESBlob& aKey,
              Counter128 aInitialCounter,
              std::uint64_t aFileOffset,
              unsigned char* aData,
              std::size_t aDataSize,
              CipherDirection aDirection);

} // namespace aes_ctr_detail
} // namespace ROCKSDB_NAMESPACE
