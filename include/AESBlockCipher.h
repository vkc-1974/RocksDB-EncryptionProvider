#pragma once

#include <cstddef>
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
#include <openssl/crypto.h>

/**
 * @file AESBlockCipher.h
 * @brief AES key/IV container (`AESBlob`) and a thin `BlockCipher` wrapper
 *        over the OpenSSL EVP API.
 *
 * The header provides two public types:
 * * `AESBlob` - a fixed-capacity, value-semantic container for AES keys and
 *   initialisation vectors (IVs), used across the project;
 * * `AESBlockCipher` - an implementation of `rocksdb::BlockCipher` which
 *   encrypts/decrypts a single AES block using AES-CTR.
 */

namespace ROCKSDB_NAMESPACE {

/**
 * @brief Fixed-capacity container for AES keys and IVs.
 *
 * The blob keeps up to `AESMaxBlobSize` (32) bytes plus the actual length.
 * Supported lengths depend on the intended usage (see `BlobUsage`):
 * * a key blob is 16, 24 or 32 bytes (AES-128/192/256);
 * * an IV blob is exactly `AESMaxIVLength` (16) bytes, because in this
 *   project the IV is the 128-bit initial counter block of AES-CTR (see
 *   `AES_CTR_CipherStream`); 96-bit (12 bytes) IVs are not supported.
 *
 * Invariants:
 * * bytes in `[length_, AESMaxBlobSize)` are always zeroed, therefore the
 *   whole internal buffer is safe to read (e.g. by a cipher) regardless of
 *   the current length;
 * * a default-constructed blob is empty (`empty() == true`, length is 0) and
 *   fully zero-initialised, so it is never in an indeterminate state.
 *
 * The blob does not carry usage information: the same type is used for keys
 * and IVs, while the usage is a property of the call site.
 *
 * @note The blob is a plain value type; copying it copies the key material.
 *       On destruction and on `reset()` the backing buffer is wiped with
 *       `OPENSSL_cleanse()`, so freed/stack memory no longer holds the key.
 *       Each copy is wiped independently when it is destroyed.
 */
class AESBlob
{
public:
    /// @brief Maximum number of bytes a blob can hold (the largest AES key).
    static constexpr std::size_t AESMaxBlobSize = 32;

    /// @brief IV length in bytes: the 128-bit AES-CTR initial counter block.
    static constexpr std::size_t AESMaxIVLength = 16;

    /// @brief Internal storage type: a fixed-size byte buffer.
    using AESBlobBody_t = std::array<unsigned char, AESMaxBlobSize>;

    /**
     * @brief Intended usage of a blob.
     *
     * Usages have different sets of supported lengths (see
     * `ValidateLength`), so the usage must be known when a blob is created.
     */
    enum class BlobUsage: int
    {
        Key = 0,  /**< AES key: 16/24/32 bytes. */
        IV = 1    /**< AES-CTR IV: exactly `AESMaxIVLength` bytes. */
    };

    /**
     * @brief Checks whether a blob of the given length is valid for the usage.
     *
     * @param[in] aLength Blob length in bytes.
     * @param[in] aUsage  Intended usage of the blob.
     *
     * @return `true` if the length is supported for @p aUsage, `false`
     *         otherwise.
     */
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

    /**
     * @brief Creates a blob without throwing.
     *
     * Validates @p aLength against the lengths supported for @p aUsage, copies
     * the data into @p aResult and zeroes the unused tail.
     *
     * @param[in]  aData    Pointer to the source bytes; must not be null.
     * @param[in]  aLength  Blob length in bytes.
     * @param[in]  aUsage   Intended usage of the blob.
     * @param[out] aResult  Destination blob.
     *
     * @return `true` on success, `false` if @p aData is null or the length is
     *         not supported for @p aUsage.
     *
     * @note On failure @p aResult is left untouched.
     * @see AESBlob::ValidateLength
     */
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

    /**
     * @brief Creates a blob without throwing, accepting any supported usage.
     *
     * This overload is intended for the value constructors, which do not know
     * whether the data is a key or an IV; it accepts a length which is valid
     * for at least one usage.
     *
     * @param[in]  aData    Pointer to the source bytes; must not be null.
     * @param[in]  aLength  Blob length in bytes.
     * @param[out] aResult  Destination blob.
     *
     * @return `true` on success, `false` otherwise; @p aResult is left
     *         untouched on failure.
     */
    static bool TryCreate(const void* aData,
                          const std::size_t aLength,
                          AESBlob& aResult)
    {
        return TryCreate(aData, aLength, BlobUsage::Key, aResult) ||
               TryCreate(aData, aLength, BlobUsage::IV, aResult);
    }

    /**
     * @brief Constructs a blob from a string of bytes.
     *
     * @param[in] aStrValue Byte string of a supported length.
     *
     * @throws std::runtime_error if the string length is not supported for
     *         any usage.
     */
    inline AESBlob(const std::string& aStrValue)
    {
        if (TryCreate(aStrValue.data(), aStrValue.size(), *this) == false) {
            throw std::runtime_error(std::format("[{0:s}] improper/unsupported blob length [{1:d}]",
                                                 __FUNCTION__,
                                                 aStrValue.size()));
        }
    }

    /**
     * @brief Constructs a blob by copying the first @p aDataLength bytes.
     *
     * @param[in] aData       Source buffer (`AESMaxBlobSize` bytes).
     * @param[in] aDataLength Number of meaningful bytes in @p aData.
     *
     * @throws std::runtime_error if @p aDataLength is not supported for any
     *         usage.
     */
    inline AESBlob(const AESBlobBody_t& aData, const std::size_t aDataLength)
    {
        if (TryCreate(aData.data(), aDataLength, *this) == false) {
            throw std::runtime_error(std::format("[{0:s}] improper/unsupported blob length [{1:d}]",
                                                 __FUNCTION__,
                                                 aDataLength));
        }
    }

    /**
     * @brief Constructs a blob by copying @p aDataLength bytes from a buffer.
     *
     * @param[in] aData       Pointer to the source bytes; must not be null.
     * @param[in] aDataLength Number of bytes to copy.
     *
     * @throws std::runtime_error if @p aData is null or @p aDataLength is not
     *         supported for any usage.
     */
    inline AESBlob(const unsigned char* aData, const std::size_t aDataLength)
    {
        if (TryCreate(aData, aDataLength, *this) == false) {
            throw std::runtime_error(std::format("[{0:s}] improper/unsupported blob length [{1:d}]",
                                                 __FUNCTION__,
                                                 aDataLength));
        }
    }

    /** @name Special member functions */
    /** @{ */
    /// @brief Constructs an empty (zero-initialised) blob.
    AESBlob() = default;
    AESBlob(const AESBlob&) = default;
    AESBlob(AESBlob&&) = default;
    AESBlob& operator=(const AESBlob&) = default;
    AESBlob& operator=(AESBlob&&) = default;

    /**
     * @brief Wipes the backing buffer and destroys the blob.
     *
     * Uses `OPENSSL_cleanse()`, which is not optimised away by the compiler,
     * so key/IV bytes do not survive in freed or stack memory.
     */
    inline ~AESBlob()
    {
        reset();
    }
    /** @} */

    /**
     * @brief Clears the blob: securely wipes the buffer and resets the length.
     */
    inline void reset()
    {
        OPENSSL_cleanse(body_.data(), body_.size());
        length_ = 0;
    }

    /**
     * @brief Checks whether the blob is empty.
     *
     * @return `true` if the blob length is 0.
     */
    inline bool empty() const
    {
        return length_ == 0;
    }

    /**
     * @brief Returns the whole internal buffer (read-only).
     *
     * The buffer is always `AESMaxBlobSize` bytes; bytes beyond the current
     * length are zeroed.
     *
     * @return Const reference to the internal buffer.
     */
    inline const AESBlobBody_t& getBlob() const
    {
        return body_;
    }

    /**
     * @brief Returns the internal buffer for in-place modification.
     *
     * @return Mutable reference to the internal buffer.
     *
     * @warning The length is not updated automatically; the caller is
     *          responsible for calling `setLength()` afterwards.
     */
    inline AESBlobBody_t& getBlobToUpdate()
    {
        return body_;
    }

    /**
     * @brief Returns the current blob length in bytes.
     *
     * @return Number of meaningful bytes in the blob.
     */
    inline std::size_t getLength() const
    {
        return length_;
    }

    /**
     * @brief Sets the blob length explicitly.
     *
     * @param[in] aValue New length in bytes; it is not validated here.
     *
     * @warning No length validation is performed; use `ValidateLength()` at
     *          the call site if the value is not trusted.
     */
    inline void setLength(const std::size_t aValue)
    {
        length_ = aValue;
    }

private:

    /// @brief Backing storage (always `AESMaxBlobSize` bytes, tail zeroed).
    AESBlobBody_t body_{};

    /// @brief Number of meaningful bytes in `body_`.
    std::size_t length_ = 0;
};


/**
 * @brief AES block cipher implemented on top of the OpenSSL EVP API.
 *
 * The class exposes a `rocksdb::BlockCipher` interface: `Encrypt()` and
 * `Decrypt()` process exactly one block (`AES_BLOCK_SIZE`, 16 bytes) in place.
 * Both directions are initialised with the same key and IV, and the cipher
 * context keeps its state between calls, so consecutive blocks form a single
 * CTR keystream.
 *
 * @warning An instance is **not** thread-safe: both directions share mutable
 *          OpenSSL contexts (`cipherEncryptCtx_`, `cipherDecryptCtx_`). Do not
 *          use the same instance from several threads.
 *
 * @note Prefer `AES_CTR_CipherStream` for file-like data: it supports random
 *       access by offset and creates a fresh context per call.
 *
 * @note This public class is explicitly `final`: callers can use composition,
 *       while the RocksDB `BlockCipher` interface remains the inheritance point.
 */
class AESBlockCipher final: public BlockCipher
{
public:
    /// @brief Owning pointer to an OpenSSL cipher context.
    using EVP_CIPHER_CTX_ptr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

    /**
     * @brief Creates a new (empty) OpenSSL cipher context.
     *
     * @return Owning pointer to the context; empty if allocation failed.
     */
    static EVP_CIPHER_CTX_ptr CreateEVPCipherCtxPtr();

    /**
     * @brief Selects the OpenSSL cipher for a key length.
     *
     * @param[in] aKey Key whose length defines the AES variant (16/24/32 bytes).
     *
     * @return AES-CTR cipher descriptor, or `nullptr` for an unsupported key
     *         length.
     */
    static const EVP_CIPHER* GetEVPCipher(const AESBlob& aKey);

    /**
     * @brief Builds an error message from the current OpenSSL error state.
     *
     * @param[in] aFunction Name of the calling function (for the message).
     *
     * @return Human-readable error message.
     */
    static std::string handleError(const char* aFunction);

    /**
     * @brief Returns the AES block size used by the cipher.
     *
     * @return `AES_BLOCK_SIZE` (16) bytes.
     */
    static constexpr std::size_t BlockSizeValue()
    {
        return AES_BLOCK_SIZE;
    }

    /**
     * @brief Constructs the cipher and initialises both directions.
     *
     * @param[in] aKey AES key (16/24/32 bytes).
     * @param[in] aIV  Initialisation vector (16 bytes).
     *
     * @throws std::invalid_argument if the key or IV length is unsupported.
     * @throws std::runtime_error if a cipher context cannot be created or
     *         OpenSSL fails to initialise the cipher.
     */
    AESBlockCipher(const AESBlob& aKey, const AESBlob& aIV);
    ~AESBlockCipher() override = default;

    /**
     * @brief Returns the provider name (`"AESBlockCipher"`).
     *
     * @return Static string with the name.
     */
    const char* Name() const override;

    /**
     * @brief Returns the block size in bytes.
     *
     * @return `AES_BLOCK_SIZE` (16).
     */
    size_t BlockSize() override;

    /**
     * @brief Encrypts one block in place.
     *
     * @param[in,out] aData Buffer of `BlockSize()` bytes.
     *
     * @return `Status::OK()` on success, an error `Status` on OpenSSL failure
     *         or if the produced size does not match the block size.
     */
    Status Encrypt(char* aData) override;

    /**
     * @brief Decrypts one block in place.
     *
     * @param[in,out] aData Buffer of `BlockSize()` bytes.
     *
     * @return `Status::OK()` on success, an error `Status` on OpenSSL failure
     *         or if the produced size does not match the block size.
     */
    Status Decrypt(char* aData) override;

private:

    /// @brief Name reported by `Name()`.
    static constexpr char AESBlockCipherName[] = "AESBlockCipher";

    /// @brief AES key used by both directions.
    AESBlob key_;

    /// @brief Initialisation vector used by both directions.
    AESBlob iv_;

    /// @brief OpenSSL context for the encrypting direction.
    EVP_CIPHER_CTX_ptr cipherEncryptCtx_;

    /// @brief OpenSSL context for the decrypting direction.
    EVP_CIPHER_CTX_ptr cipherDecryptCtx_;
};

/// @brief Shared pointer to `AESBlockCipher`.
using AESBlockCipherSptr_t = std::shared_ptr<AESBlockCipher>;

}  // namespace ROCKSDB_NAMESPACE
