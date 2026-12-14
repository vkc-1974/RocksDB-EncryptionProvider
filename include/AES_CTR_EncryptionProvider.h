#pragma once

#include "AES_CTR_CipherStream.h"

/**
 * @file AES_CTR_EncryptionProvider.h
 * @brief RocksDB `EncryptionProvider` implementation based on AES-CTR and a
 *        per-file encryption header.
 */

namespace ROCKSDB_NAMESPACE
{
/**
 * @brief RocksDB encryption provider which encrypts every file with a unique
 *        file key using AES-CTR.
 *
 * For each file RocksDB asks the provider to create a file prefix
 * (`CreateNewPrefix()`), and later to create a cipher stream for that prefix
 * (`CreateCipherStream()`). The prefix carries everything needed to decrypt
 * the file: a magic string, the file key wrapped (encrypted) with the master
 * key, and the file IV in plain form.
 *
 * @par Encryption header layout (1024 bytes)
 * | Offset            | Field                                  | Size      |
 * |-------------------|----------------------------------------|-----------|
 * | 0                 | magic (`"Encrypted"`)                  | 9         |
 * | 9                 | file key length (bytes)                | 1         |
 * | 10                | file key encrypted with the master key | 16/24/32  |
 * | 10 + key length   | IV length (bytes)                      | 1         |
 * | 11 + key length   | file IV (plain)                        | 16        |
 * | ...               | zero padding up to                     | 1024      |
 *
 * The key length defines the AES variant used for the file (AES-128/192/256);
 * the IV is the 128-bit initial CTR counter block (see
 * `AES_CTR_CipherStream`), so only 16-byte IVs are accepted.
 *
 * @warning Exceptions must never propagate out of the overridden methods:
 *          RocksDB is not exception-safe. All errors are reported via
 *          `Status` (see the RocksDB `EncryptionProvider` contract).
 *
 * @note The same master key is used for all files, while every file gets its
 *       own random key and IV, so a file key compromise does not affect other
 *       files.
 *
 * @todo Authenticate the header and the data (e.g. HMAC/GCM); currently a
 *       modified ciphertext or header is not detected.
 */
class AES_CTR_EncryptionProvider: public EncryptionProvider
{
public:

    /**
     * @brief Constructs the provider from a master key.
     *
     * @param[in] aKey Master key (16/24/32 bytes) used to wrap per-file keys.
     *
     * @throws std::runtime_error if the key length is not supported.
     */
    explicit AES_CTR_EncryptionProvider(const AESBlob& aKey);

    /**
     * @brief Returns the provider name (`"AES_CTR_EncryptionProvider"`).
     *
     * @return Static string with the name.
     */
    const char* Name() const override;

    /**
     * @brief Returns the length of the file prefix (encryption header).
     *
     * @return `EncryptionHeaderLength` (1024) bytes.
     */
    size_t GetPrefixLength() const override;

    /**
     * @brief Creates a new encryption header for a file.
     *
     * Generates a random file key (of the master key size) and a random
     * 16-byte IV, encrypts the file key with the master key and writes the
     * header into @p aPrefix.
     *
     * @param[in]  aFName        File name (for diagnostics only).
     * @param[out] aPrefix       Buffer to write the header into.
     * @param[in]  aPrefixLength Buffer length; must equal `GetPrefixLength()`.
     *
     * @return `Status::OK()` on success, `Status::Corruption()` if the length
     *         is wrong, or an I/O `Status` on a random generator failure.
     *
     * @note Must not throw.
     */
    Status CreateNewPrefix(const std::string& aFName,
                           char* aPrefix,
                           size_t aPrefixLength) const override;

    /**
     * @brief Creates a cipher stream for a file from its stored prefix.
     *
     * Parses the encryption header in @p aPrefix, decrypts the file key and
     * returns a new AES-CTR cipher stream bound to that file.
     *
     * @param[in]  aFName   File name (for diagnostics only).
     * @param[in]  aOptions File options (currently unused).
     * @param[in]  aPrefix  File prefix as read from the file.
     * @param[out] aResult  Receives the new cipher stream.
     *
     * @return `Status::OK()` on success, `Status::Corruption()` for a
     *         truncated or invalid header, or an error `Status` on failure.
     *
     * @note Must not throw: all header parsing errors are converted to
     *       `Status`.
     */
    Status CreateCipherStream(const std::string& aFName,
                              const EnvOptions& aOptions,
                              Slice& aPrefix,
                              BlockAccessCipherStreamPtr_t* aResult) override;

    /**
     * @brief Adds a cipher to the provider (not supported).
     *
     * @param[in] aDescriptor Cipher descriptor (unused).
     * @param[in] aCipher     Cipher data (unused).
     * @param[in] aLen        Cipher data length (unused).
     * @param[in] aForWrite   Direction flag (unused).
     *
     * @return Always `Status::NotSupported()`: cipher management is not
     *         implemented.
     */
    Status AddCipher(const std::string& aDescriptor,
                     const char* aCipher,
                     size_t aLen,
                     bool aForWrite) override;
private:

    /**
     * @brief Decrypted per-file encryption parameters.
     */
    struct FileEncryptionInfo
    {
        /// @brief Per-file key (decrypted from the header).
        AESBlob key_{};

        /// @brief Per-file initial counter block (plain in the header).
        AESBlob iv_{};
    };

    /// @brief Total length of the file prefix / encryption header.
    static constexpr size_t EncryptionHeaderLength = 1024;

    /// @brief Provider name (kept for reference; see `Name()`).
    static constexpr char AESEncryptionProviderName[] = "AES_CTR_EncryptionProvider";

    /// @brief Magic string at the beginning of every encrypted file.
    static constexpr char EncryptionHeaderMagic[] = "Encrypted";

    /// @brief Length of the magic string without the terminating zero.
    static constexpr std::size_t EncryptionHeaderMagicLength = sizeof(EncryptionHeaderMagic) - sizeof(EncryptionHeaderMagic[0]);

    /**
     * @brief Generates @p aKeySize random bytes (cryptographically secure).
     *
     * @param[in]  aKeySize Number of bytes to generate.
     * @param[out] aFileKey Blob receiving the random bytes and the new length.
     *
     * @return `Status::OK()` on success, `Status::IOError()` if the random
     *         generator failed.
     */
    static Status GenerateFileKey(const size_t aKeySize, AESBlob& aFileKey);

    /**
     * @brief Encrypts a file key in place with the master key.
     *
     * Uses the master key with a zero counter and offset 0 (key wrapping).
     *
     * @param[in,out] aFileKey File key to encrypt; length is preserved.
     *
     * @return `Status::OK()` on success, an error `Status` on failure.
     */
    Status EncryptFileKey(AESBlob& aFileKey) const;

    /**
     * @brief Decrypts a file key in place with the master key.
     *
     * @param[in,out] aFileKey Wrapped file key; length is preserved.
     *
     * @return `Status::OK()` on success, an error `Status` on failure.
     */
    Status DecryptFileKey(AESBlob& aFileKey) const;

    /**
     * @brief Writes a new encryption header into a buffer.
     *
     * @param[out] aPrefixBuf       Buffer for the header, at least
     *                              `EncryptionHeaderLength` bytes.
     * @param[in]  aPrefixBufLength Buffer length.
     *
     * @return `Status::OK()` on success, `Status::InvalidArgument()` if the
     *         buffer is too small, or an error `Status` on failure.
     */
    Status WriteEncryptionHeader(char* aPrefixBuf,
                                 const std::size_t aPrefixBufLength) const;

    /**
     * @brief Parses and validates an encryption header.
     *
     * Checks the magic, both blob lengths and the zero padding, then unwraps
     * the file key. Never throws; on failure @p aFileInfoData is untouched.
     *
     * @param[in]  aPrefix       File prefix (`EncryptionHeaderLength` bytes).
     * @param[out] aFileInfoData Parsed file key and IV.
     *
     * @return `Status::OK()` on success, `Status::Corruption()` for an
     *         invalid/truncated header, or an error `Status` if the file key
     *         cannot be decrypted.
     */
    Status ReadEncryptionHeader(const Slice& aPrefix,
                                FileEncryptionInfo& aFileInfoData) const;

    /**
     * @brief Reads a length-prefixed blob from the header.
     *
     * The blob is stored as a one-byte length followed by the bytes; the
     * length is validated against @p aUsage and the remaining header size.
     *
     * @param[in,out] aPtr       Current read position; advanced on success.
     * @param[in,out] aRemaining Bytes left in the header; decreased on success.
     * @param[in]     aUsage     Expected blob usage (key or IV).
     * @param[out]    aResult    Parsed blob.
     *
     * @return `Status::OK()` on success, `Status::Corruption()` if the header
     *         is truncated or contains an unsupported length.
     */
    static Status ReadBlob(const char*& aPtr,
                           std::size_t& aRemaining,
                           const AESBlob::BlobUsage aUsage,
                           AESBlob& aResult);

    /**
     * @brief Creates an AES-CTR cipher stream from decrypted file parameters.
     *
     * @param[in]  aFileInfo    Decrypted file key and IV.
     * @param[out] aResultStream Receives the new cipher stream.
     *
     * @return `Status::OK()` on success.
     */
    Status NewAESCTRCipherStream(const FileEncryptionInfo& aFileInfo,
                                 AES_CTR_CipherStreamPtr_t& aResultStream) const;

    /// @brief Master key used to wrap/unwrap per-file keys.
    AESBlob key_;
};

}  // namespace ROCKSDB_NAMESPACE
