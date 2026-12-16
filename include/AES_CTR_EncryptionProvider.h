#pragma once

#include <array>
#include <cstdint>
#include <string>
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
 * (`CreateCipherStream()`). The prefix (1024 bytes) carries everything needed
 * to decrypt the file: a magic string, a format version, the master key id,
 * a random IV used to wrap the file key, the wrapped file key, the file IV in
 * plain form and an HMAC-SHA256 which authenticates the whole header.
 *
 * @par Encryption header layout (format version 2, 1024 bytes)
 * | Offset            | Field                                  | Size      |
 * |-------------------|----------------------------------------|-----------|
 * | 0                 | magic (`"Encrypted"`)                  | 9         |
 * | 9                 | format version (`2`)                   | 1         |
 * | 10                | flags (bit 0: header is authenticated) | 1         |
 * | 11                | master key id (big-endian)             | 4         |
 * | 15                | key-wrap IV length (`16`)              | 1         |
 * | 16                | key-wrap IV (random, plain)            | 16        |
 * | 32                | file key length (`16`/`24`/`32`)       | 1         |
 * | 33                | file key wrapped with the master key   | 16/24/32  |
 * | 33 + key length   | file IV length (`16`)                  | 1         |
 * | 34 + key length   | file IV (plain)                        | 16        |
 * | ...               | zero padding                           | -         |
 * | 992               | HMAC-SHA256 (header[0..992))           | 32        |
 *
 * The per-file key is wrapped with the master key using AES-CTR and a random
 * per-file wrap IV, so a keystream is never reused for different keys. The
 * header HMAC covers every field above, therefore a modified header (including
 * the plain file IV) is rejected with `Status::Corruption` instead of
 * producing silently corrupted plaintext.
 *
 * @warning Exceptions must never propagate out of the overridden methods:
 *          RocksDB is not exception-safe. All errors are reported via
 *          `Status` (see the RocksDB `EncryptionProvider` contract).
 *
 * @warning The data itself is still encrypted with plain AES-CTR, which does
 *          not authenticate ciphertext. Header tampering is detected, data
 *          tampering is not.
 *
 * @note The same master key is used for all files, while every file gets its
 *       own random key, wrap IV and file IV. The master key id stored in the
 *       header is derived from the master key (SHA-256), which makes future
 *       key rotation possible.
 *
 * @note The header is not bound to the file name: RocksDB may create a file
 *       under a temporary name and rename it afterwards, so a file name cannot
 *       be used as stable associated data. The HMAC still detects any
 *       modification of the header itself.
 *
 * @note Format version 1 (unversioned, unauthenticated header) is no longer
 *       accepted: databases created by older versions must be recreated or
 *       migrated.
 *
 * @par File lifecycle
 * Every RocksDB file must be freshly created and never recycled in place: a
 * new random file key and IV are generated only in `CreateNewPrefix()`. If
 * `recycle_log_file_num` is non-zero, RocksDB reuses old WAL files without
 * creating a new file, so an old encryption header/key/IV could be reused
 * (for AES-CTR that risks keystream reuse, and the provider's invariant is
 * violated). Callers using this provider with RocksDB must keep
 * `rocksdb::Options::recycle_log_file_num = 0`; `PersistentQueue::create()`
 * sets this explicitly.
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
     * Generates a random file key (of the master key size), a random key-wrap
     * IV and a random 16-byte file IV, wraps the file key with the master key,
     * writes the header into @p aPrefix and authenticates it with HMAC-SHA256.
     *
     * @param[in]  aFName        File name (diagnostics only).
     * @param[out] aPrefix       Buffer to write the header into.
     * @param[in]  aPrefixLength Buffer length; must equal `GetPrefixLength()`.
     *
     * @return `Status::OK()` on success, `Status::Corruption()` if the length
     *         is wrong, or an I/O `Status` on a random generator/HMAC failure.
     *
     * @note Must not throw.
     */
    Status CreateNewPrefix(const std::string& aFName,
                           char* aPrefix,
                           size_t aPrefixLength) const override;

    /**
     * @brief Creates a cipher stream for a file from its stored prefix.
     *
     * Authenticates the header with HMAC-SHA256, validates the version, master
     * key id and both blob lengths, unwraps the file key and returns a new
     * AES-CTR cipher stream bound to that file.
     *
     * @param[in]  aFName   File name (diagnostics only).
     * @param[in]  aOptions File options (currently unused).
     * @param[in]  aPrefix  File prefix as read from the file.
     * @param[out] aResult  Receives the new cipher stream.
     *
     * @return `Status::OK()` on success, `Status::Corruption()` for a
     *         truncated, modified or otherwise invalid header, or an error
     *         `Status` on failure.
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

    /// @brief Supported header format version.
    static constexpr unsigned char EncryptionHeaderVersion = 2;

    /// @brief Offset of the format version field.
    static constexpr std::size_t EncryptionHeaderVersionOffset = EncryptionHeaderMagicLength;

    /// @brief Offset of the flags field.
    static constexpr std::size_t EncryptionHeaderFlagsOffset = EncryptionHeaderVersionOffset + 1;

    /// @brief Header is authenticated with HMAC-SHA256.
    static constexpr unsigned char EncryptionHeaderFlagAuthenticated = 0x01;

    /// @brief Offset of the master key id field.
    static constexpr std::size_t EncryptionHeaderKeyIdOffset = EncryptionHeaderFlagsOffset + 1;

    /// @brief Length of the master key id field.
    static constexpr std::size_t EncryptionHeaderKeyIdLength = 4;

    /// @brief Offset of the key-wrap IV length field.
    static constexpr std::size_t EncryptionHeaderWrapIVLengthOffset = EncryptionHeaderKeyIdOffset + EncryptionHeaderKeyIdLength;

    /// @brief Offset of the key-wrap IV (random, stored in plain form).
    static constexpr std::size_t EncryptionHeaderWrapIVOffset = EncryptionHeaderWrapIVLengthOffset + 1;

    /// @brief Length of the key-wrap IV (128-bit CTR counter block).
    static constexpr std::size_t EncryptionHeaderWrapIVLength = AESBlob::AESMaxIVLength;

    /// @brief Offset of the file key length field.
    static constexpr std::size_t EncryptionHeaderKeyLengthOffset = EncryptionHeaderWrapIVOffset + EncryptionHeaderWrapIVLength;

    /// @brief Offset of the wrapped file key.
    static constexpr std::size_t EncryptionHeaderKeyOffset = EncryptionHeaderKeyLengthOffset + 1;

    /// @brief Length of the header HMAC-SHA256.
    static constexpr std::size_t EncryptionHeaderHmacLength = 32;

    /// @brief Offset of the header HMAC-SHA256 (authenticates bytes before it).
    static constexpr std::size_t EncryptionHeaderHmacOffset = EncryptionHeaderLength - EncryptionHeaderHmacLength;

    /**
     * @brief Derives the master key id from the key material.
     *
     * The id is the first four bytes (big-endian) of `SHA-256(key)`.
     *
     * @param[in] aKey Master key.
     *
     * @return 32-bit key identifier.
     */
    static std::uint32_t ComputeKeyId(const AESBlob& aKey);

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
     * Uses the per-file wrap IV stored in the header, so the keystream is
     * never reused for different keys.
     *
     * @param[in,out] aFileKey File key to encrypt; length is preserved.
     * @param[in]     aWrapIV  Random per-file key-wrap IV (16 bytes).
     *
     * @return `Status::OK()` on success, an error `Status` on failure.
     */
    Status EncryptFileKey(AESBlob& aFileKey, const AESBlob& aWrapIV) const;

    /**
     * @brief Decrypts a file key in place with the master key.
     *
     * @param[in,out] aFileKey Wrapped file key; length is preserved.
     * @param[in]     aWrapIV  Random per-file key-wrap IV (16 bytes).
     *
     * @return `Status::OK()` on success, an error `Status` on failure.
     */
    Status DecryptFileKey(AESBlob& aFileKey, const AESBlob& aWrapIV) const;

    using HMACBody_t = std::array<unsigned char, EncryptionHeaderHmacLength>;

    /**
     * @brief Computes the header HMAC-SHA256.
     *
     * The authentication tag covers the first `EncryptionHeaderHmacOffset`
     * bytes of the header.
     *
     * @param[in]  aHeader       Header bytes.
     * @param[in]  aHeaderLength Number of authenticated header bytes.
     * @param[out] aHmac         Receives the 32-byte tag.
     *
     * @return `Status::OK()` on success, `Status::IOError()` on OpenSSL
     *         failure.
     */

    Status ComputeHeaderHmac(const char* aHeader,
                             const std::size_t aHeaderLength,
                             HMACBody_t& aHmac) const;

    /**
     * @brief Verifies the header HMAC-SHA256 in constant time.
     *
     * @param[in] aPrefix Header bytes.
     *
     * @return `Status::OK()` if the tag matches, `Status::Corruption()` if it
     *         does not, `Status::IOError()` on OpenSSL failure.
     */
    Status VerifyHeaderHmac(const Slice& aPrefix) const;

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
     * Checks the size, magic, version and HMAC first, then validates the
     * master key id, both blob lengths and the zero padding, and finally
     * unwraps the file key. Never throws; on failure @p aFileInfoData is
     * untouched.
     *
     * @param[in]  aPrefix       File prefix (`EncryptionHeaderLength` bytes).
     * @param[out] aFileInfoData Parsed file key and IV.
     *
     * @return `Status::OK()` on success, `Status::Corruption()` for an
     *         invalid/truncated/unauthenticated header, or an error `Status`
     *         if the file key cannot be decrypted.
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

    /// @brief Master key id stored in every header (see `ComputeKeyId`).
    std::uint32_t keyId_ = 0;
};

}  // namespace ROCKSDB_NAMESPACE
