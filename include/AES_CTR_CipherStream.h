#pragma once

#include <cstdlib>
#include <rocksdb/env_encryption.h>
#include <rocksdb/status.h>
#include <openssl/evp.h>
#include <openssl/aes.h>
#include "AESBlockCipher.h"

/**
 * @file AES_CTR_CipherStream.h
 * @brief Random-access AES-CTR stream used by the RocksDB encryption provider.
 *
 * `AES_CTR_CipherStream` implements `rocksdb::BlockAccessCipherStream` on top
 * of AES-CTR: the file offset is mapped onto the 128-bit counter block, so any
 * part of a file can be encrypted/decrypted independently of the rest.
 */

namespace ROCKSDB_NAMESPACE
{
class AES_CTR_EncryptionProvider;

/**
 * @brief AES-CTR cipher stream with random access at block level.
 *
 * For a call with file offset `aFileOffset` the initial counter is computed as
 * `initialIV + aFileOffset / AES_BLOCK_SIZE`, and the first
 * `aFileOffset % AES_BLOCK_SIZE` bytes of the keystream are skipped. Therefore
 * `Encrypt()`/`Decrypt()` require neither offset alignment nor a whole number
 * of blocks: any `(offset, size)` pair produces the same bytes as the same
 * region of a single sequential pass over the file.
 *
 * Data format is compatible with OpenSSL: the IV is treated as a 128-bit
 * big-endian counter which is incremented by one per block.
 *
 * @warning AES-CTR provides confidentiality only; it does **not** authenticate
 *          data. A modified ciphertext is silently decrypted into modified
 *          plaintext.
 *
 * @note Instances are immutable after construction and every `Encrypt()` /
 *       `Decrypt()` call creates its own OpenSSL context, so a single stream
 *       may be used from several threads.
 */
class AES_CTR_CipherStream: public BlockAccessCipherStream
{
public:
    /// @brief Shared pointer to a `rocksdb::BlockCipher` (unused by this class).
    using BlockCipherSptr_t = std::shared_ptr<BlockCipher>;

    /**
     * @brief Constructs a stream from a file key and a file IV.
     *
     * @param[in] aKey File key (16/24/32 bytes).
     * @param[in] aIV  Initial counter block, exactly `AESBlob::AESMaxIVLength`
     *                 (16) bytes.
     *
     * @throws std::invalid_argument if the key length is not 16/24/32 bytes or
     *         the IV length is not 16 bytes (a blob is not bound to its usage,
     *         so e.g. a 24-byte key passed as IV is rejected here).
     *
     * @note The IV is interpreted as a 128-bit big-endian counter: the first
     *       8 bytes are the high half, the next 8 bytes are the low half.
     */
    explicit AES_CTR_CipherStream(const AESBlob& aKey,
                                  const AESBlob& aIV);

    /**
     * @brief Returns the cipher block size.
     *
     * @return `AES_BLOCK_SIZE` (16) bytes.
     */
    size_t BlockSize() override;

    /**
     * @brief Encrypts a buffer in place at the given file offset.
     *
     * @param[in]     aFileOffset Offset from the beginning of the stream.
     * @param[in,out] aData       Data buffer.
     * @param[in]     aDataSize   Number of bytes in @p aData.
     *
     * @return `Status::OK()` on success, an error `Status` on OpenSSL failure.
     */
    Status Encrypt(uint64_t aFileOffset, char* aData, size_t aDataSize) override;

    /**
     * @brief Decrypts a buffer in place at the given file offset.
     *
     * @param[in]     aFileOffset Offset from the beginning of the stream.
     * @param[in,out] aData       Data buffer.
     * @param[in]     aDataSize   Number of bytes in @p aData.
     *
     * @return `Status::OK()` on success, an error `Status` on OpenSSL failure.
     */
    Status Decrypt(uint64_t aFileOffset, char* aData, size_t aDataSize) override;

protected:
    //
    // Following methods required by BlockAccessCipherStream are unused
    //

    /**
     * @brief Reserves the scratch buffer (unused).
     *
     * @param[out] aScratch Scratch buffer to resize to the block size.
     *
     * @note `EncryptBlock()`/`DecryptBlock()` are never called, so this method
     *       is provided only to satisfy the interface.
     */
    void AllocateScratch(std::string& aScratch) override;

    /**
     * @brief Block-level encryption hook (not supported).
     *
     * @param[in] aBlockIndex Block index (unused).
     * @param[in] aData       Block data (unused).
     * @param[in] aScratch    Scratch buffer (unused).
     *
     * @return Always `Status::NotSupported()`: the stream works with byte
     *         ranges, not with individual blocks.
     */
    Status EncryptBlock(uint64_t aBlockIndex, char* aData, char* aScratch) override;

    /**
     * @brief Block-level decryption hook (not supported).
     *
     * @param[in] aBlockIndex Block index (unused).
     * @param[in] aData       Block data (unused).
     * @param[in] aScratch    Scratch buffer (unused).
     *
     * @return Always `Status::NotSupported()`: the stream works with byte
     *         ranges, not with individual blocks.
     */
    Status DecryptBlock(uint64_t aBlockIndex, char* aData, char* aScratch) override;

private:

    /// @brief Direction of the cipher operation.
    enum class EncryptType: int
    {
        Decrypt = 0,  /**< Decryption (OpenSSL `EVP_CipherInit` `enc` == 0). */
        Encrypt = 1   /**< Encryption (OpenSSL `EVP_CipherInit` `enc` == 1). */
    };

    /**
     * @brief Returns the cipher block size as a constant expression.
     *
     * @return `AES_BLOCK_SIZE` (16) bytes.
     */
    static constexpr size_t BlockSizeValue()
    {
        return AES_BLOCK_SIZE;
    }

    /**
     * @brief Reads a 64-bit big-endian value.
     *
     * @param[in] aSrc Pointer to 8 bytes.
     *
     * @return Decoded value in host byte order.
     */
    static uint64_t GetBigEndian64(const unsigned char* aSrc);

    /**
     * @brief Writes a 64-bit value in big-endian order.
     *
     * @param[in] aValue Value to encode.
     * @param[out] aDst  Pointer to the destination (8 bytes).
     */
    static void PutBigEndian64(const uint64_t aValue, unsigned char* aDst);

    /**
     * @brief Encrypts/decrypts a buffer with an explicit key, IV and offset.
     *
     * This is the core routine used both by the stream itself and by the
     * encryption provider to wrap/unwrap per-file keys.
     *
     * @param[in]     aKey            AES key (16/24/32 bytes).
     * @param[in]     aInitialIVHigh  High 64 bits of the initial counter.
     * @param[in]     aInitialIVLow   Low 64 bits of the initial counter.
     * @param[in]     aFileOffset     Offset of @p aData in the stream.
     * @param[in,out] aData           Data buffer.
     * @param[in]     aDataSize       Number of bytes in @p aData.
     * @param[in]     aEncryptType    Operation direction.
     *
     * @return `Status::OK()` on success, `Status::InvalidArgument()` for an
     *         unsupported key length, or an error `Status` on OpenSSL failure
     *         or an unexpected output size.
     *
     * @note Full blocks are processed in chunks that fit into OpenSSL's `int`
     *       length parameter, so buffers larger than `INT_MAX` are supported.
     */
    static Status Cipher(const AESBlob& aKey,
                         const uint64_t aInitialIVHigh,
                         const uint64_t aInitialIVLow,
                         const uint64_t aFileOffset,
                         unsigned char* aData,
                         const size_t aDataSize,
                         const EncryptType aEncryptType);

    /**
     * @brief Encrypts/decrypts a buffer at the given offset.
     *
     * @param[in]     aFileOffset  Offset from the beginning of the stream.
     * @param[in,out] aData        Data buffer.
     * @param[in]     aDataSize    Number of bytes in @p aData.
     * @param[in]     aEncryptType Operation direction.
     *
     * @return `Status::OK()` on success, an error `Status` on failure.
     */
    Status Cipher(const uint64_t aFileOffset,
                  char* aData,
                  const size_t aDataSize,
                  const EncryptType aEncryptType) const;

    /// @brief File key used by the stream.
    AESBlob key_;

    /// @brief Initial counter block (16 bytes).
    AESBlob iv_;

    /// @brief High 64 bits of the initial counter (big-endian decoded).
    const uint64_t initialIVHigh_;

    /// @brief Low 64 bits of the initial counter (big-endian decoded).
    const uint64_t initialIVLow_;

    friend class AES_CTR_EncryptionProvider;
};

/// @brief Owning pointer to a RocksDB `BlockAccessCipherStream`.
using BlockAccessCipherStreamPtr_t = std::unique_ptr<BlockAccessCipherStream>;

/// @brief Owning pointer to `AES_CTR_CipherStream`.
using AES_CTR_CipherStreamPtr_t = std::unique_ptr<AES_CTR_CipherStream>;

/// @brief Shared pointer to `AES_CTR_CipherStream`.
using AES_CTR_CipherStreamSptr_t = std::shared_ptr<AES_CTR_CipherStream>;

} //  namespase ROCKSDB_NAMESPACE
