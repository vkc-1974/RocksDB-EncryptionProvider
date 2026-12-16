#pragma once

#include <array>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <system_error>
#include <openssl/crypto.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif
#include <openssl/evp.h>
#include <boost/program_options.hpp>
#include "PersistenceQueueMessage.h"

/**
 * @file QueueConfig.h
 * @brief Shared configuration helpers for the `QueueWriter` and `QueueReader`
 *        command-line applications.
 *
 * The header centralizes the queue type, on-disk path, mandatory payload
 * version, key loading (key file, environment variable or plaintext mode) and
 * exit codes so both applications behave identically.
 */

/**
 * @brief Shared application-level queue configuration helpers.
 */
namespace QueueApp
{

/// @brief Maximum serialized element size accepted by the CLI applications (3 MiB).
constexpr std::size_t MaxRawDataSize = 3 * 1024 * 1024;

/// @brief Payload alignment used by the CLI applications (AES block size, 16 bytes).
constexpr std::size_t QueueAlignment = ROCKSDB_NAMESPACE::AESBlockCipher::BlockSizeValue();

/// @brief Queue type used by the CLI applications.
using Queue_t = PersistentQueue<PersistenceQueueMessage,
                                PersistenceQueueMessageSerializer,
                                PersistenceQueueMessageDeserializer,
                                MaxRawDataSize,
                                QueueAlignment>;

/**
 * @brief Process exit codes shared by both CLI applications.
 */
enum class ExitCode: int
{
    Success = 0,         /**< Operation completed successfully. */
    GeneralError = 1,    /**< Invalid arguments/configuration, open error or unhandled exception. */
    DataError = 2,       /**< Corrupted/unreadable queue data (reader fetch failure). */
    OperationFailed = 3  /**< A queue write operation (`enqueue()`/`pop()`) failed. */
};

/// @brief Environment variable carrying the queue passphrase.
constexpr char KeyEnvironmentVariable[] = "ROCKSDB_EP_QUEUE_KEY";

/// @brief PBKDF2-HMAC-SHA256 iteration count used for passphrase derivation.
constexpr int KdfIterations = 100000;

/// @brief Derived AES key length in bytes (AES-256).
constexpr std::size_t DerivedKeyLength = 32;

/// @brief Maximum accepted passphrase/key-file size in bytes.
constexpr std::size_t MaxPassphraseLength = 4096;

/// @brief Fixed application salt for PBKDF2-HMAC-SHA256.
constexpr char KdfSalt[] = "RocksDB-EncryptionProvider/PersistentQueue/v1";

/**
 * @brief Securely wipes a sensitive string and clears it.
 *
 * @param[in,out] aValue String holding a passphrase or key material.
 */
inline void SecureWipe(std::string& aValue)
{
    if (!aValue.empty()) {
        OPENSSL_cleanse(aValue.data(), aValue.size());
    }
    aValue.clear();
}

/**
 * @brief Adds the queue options shared by writer and reader.
 *
 * Adds `--root`, `--queue-name`, `--key-file` and `--plaintext`.
 *
 * @param[in,out] aDescription Boost.Program_options description to extend.
 */
inline void AddCommonOptions(boost::program_options::options_description& aDescription)
{
    aDescription.add_options()
        ("root",
         boost::program_options::value<std::string>()->default_value("."),
         "Root directory of the persistence queue")
        ("queue-name",
         boost::program_options::value<std::string>()->default_value("fifo_queue"),
         "Name of the persistence queue")
        ("key-file",
         boost::program_options::value<std::string>()->default_value(std::string()),
         "Path to a file containing the queue passphrase (mutually exclusive with the environment key and --plaintext)")
        ("plaintext",
         boost::program_options::bool_switch()->default_value(false),
         "Open the queue without encryption (mutually exclusive with key sources)");
}

/**
 * @brief Builds the on-disk queue database path.
 *
 * The path is `<root>/<PersistenceQueueMessage::PayloadVersion>/<queueName>.db`.
 *
 * @param[in] aRoot      Root directory.
 * @param[in] aQueueName Queue name.
 *
 * @return Path to the RocksDB database directory.
 */
inline std::filesystem::path BuildQueuePath(const std::string& aRoot,
                                            const std::string& aQueueName)
{
    return std::filesystem::path(aRoot) /
        std::to_string(PersistenceQueueMessage::PayloadVersion) /
        (aQueueName + ".db");
}

/**
 * @brief Creates the parent directory of a queue database path.
 *
 * @param[in] aQueuePath Queue database path.
 *
 * @return Empty expected on success, or an error message if directory creation
 *         failed.
 */
inline std::expected<void, std::string> EnsureParentDirectory(
    const std::filesystem::path& aQueuePath)
{
    const std::filesystem::path sParent = aQueuePath.parent_path();
    if (sParent.empty()) {
        return {};
    }

    std::error_code sErrorCode;
    std::filesystem::create_directories(sParent, sErrorCode);
    if (sErrorCode) {
        return std::unexpected(std::string("Failed to create queue directory [") +
                               sParent.string() + "]: " + sErrorCode.message());
    }

    return {};
}

/**
 * @brief Reads a passphrase from a key file.
 *
 * Rejects missing/non-regular/empty files and files larger than
 * `MaxPassphraseLength`. Trailing CR/LF characters are stripped.
 *
 * @param[in] aPath Path to the key file.
 *
 * @return Passphrase bytes on success, or an error message.
 */
inline std::expected<std::string, std::string> ReadKeyFile(
    const std::filesystem::path& aPath)
{
    std::error_code sErrorCode;
    if (!std::filesystem::exists(aPath, sErrorCode) ||
        !std::filesystem::is_regular_file(aPath, sErrorCode)) {
        return std::unexpected(std::string("Key file [") + aPath.string() +
                               "] does not exist or is not a regular file");
    }

    const std::uintmax_t sFileSize = std::filesystem::file_size(aPath, sErrorCode);
    if (sErrorCode) {
        return std::unexpected(std::string("Failed to get key file size [") +
                               aPath.string() + "]: " + sErrorCode.message());
    }
    if (sFileSize == 0) {
        return std::unexpected(std::string("Key file [") + aPath.string() + "] is empty");
    }
    if (sFileSize > MaxPassphraseLength) {
        return std::unexpected(std::string("Key file [") + aPath.string() +
                               "] exceeds the maximum passphrase size");
    }

    std::ifstream sInput(aPath, std::ios::binary);
    if (!sInput.is_open()) {
        return std::unexpected(std::string("Failed to open key file [") +
                               aPath.string() + "]");
    }

    std::string sContent(static_cast<std::size_t>(sFileSize), '\0');
    sInput.read(sContent.data(), static_cast<std::streamsize>(sContent.size()));
    if (!sInput || static_cast<std::size_t>(sInput.gcount()) != sContent.size()) {
        return std::unexpected(std::string("Failed to read key file [") +
                               aPath.string() + "]");
    }

    while (!sContent.empty() &&
           (sContent.back() == '\n' || sContent.back() == '\r')) {
        sContent.pop_back();
    }

    if (sContent.empty()) {
        return std::unexpected(std::string("Key file [") + aPath.string() +
                               "] contains an empty passphrase");
    }

    return sContent;
}

/**
 * @brief Reads and removes the environment passphrase once.
 *
 * Uses `secure_getenv()` on glibc/Linux, copies the value and immediately
 * unsets `ROCKSDB_EP_QUEUE_KEY` so child processes and later code do not see
 * it.
 *
 * @return Optional passphrase (`std::nullopt` if the variable is unset), or an
 *         error message if unsetting failed or the value is invalid.
 */
inline std::expected<std::optional<std::string>, std::string> TakeEnvironmentKey()
{
#if defined(__linux__) || defined(__GLIBC__)
    const char* sRawValue = ::secure_getenv(KeyEnvironmentVariable);
#else
    const char* sRawValue = std::getenv(KeyEnvironmentVariable);
#endif

    if (sRawValue == nullptr) {
        return std::optional<std::string>{};
    }

    std::string sValue(sRawValue);

#if defined(_WIN32)
    if (_putenv_s(KeyEnvironmentVariable, "") != 0) {
        return std::unexpected(std::string("Failed to unset environment variable [") +
                               KeyEnvironmentVariable + "]");
    }
#else
    if (::unsetenv(KeyEnvironmentVariable) != 0) {
        return std::unexpected(std::string("Failed to unset environment variable [") +
                               KeyEnvironmentVariable + "]");
    }
#endif

    if (sValue.empty()) {
        return std::unexpected(std::string("Environment variable [") +
                               KeyEnvironmentVariable + "] is empty");
    }
    if (sValue.size() > MaxPassphraseLength) {
        return std::unexpected(std::string("Environment variable [") +
                               KeyEnvironmentVariable +
                               "] exceeds the maximum passphrase size");
    }

    return sValue;
}

/**
 * @brief Derives a 256-bit AES key from a passphrase with PBKDF2-HMAC-SHA256.
 *
 * Uses `KdfIterations` iterations, the fixed `KdfSalt` and produces
 * `DerivedKeyLength` bytes.
 *
 * @param[in] aPassphrase Non-empty passphrase.
 *
 * @return Derived AES-256 key blob, or an error message on OpenSSL failure.
 */
inline std::expected<ROCKSDB_NAMESPACE::AESBlob, std::string> DeriveKey(
    const std::string& aPassphrase)
{
    if (aPassphrase.empty()) {
        return std::unexpected("Passphrase is empty");
    }
    if (aPassphrase.size() > static_cast<std::size_t>(INT_MAX)) {
        return std::unexpected("Passphrase is too long");
    }

    std::array<unsigned char, DerivedKeyLength> sKey{};
    const int sStatus = PKCS5_PBKDF2_HMAC(
        aPassphrase.data(),
        static_cast<int>(aPassphrase.size()),
        reinterpret_cast<const unsigned char*>(KdfSalt),
        static_cast<int>(sizeof(KdfSalt) - 1),
        KdfIterations,
        EVP_sha256(),
        static_cast<int>(sKey.size()),
        sKey.data());

    if (sStatus != 1) {
        OPENSSL_cleanse(sKey.data(), sKey.size());
        return std::unexpected("PBKDF2-HMAC-SHA256 key derivation failed");
    }

    ROCKSDB_NAMESPACE::AESBlob sResult;
    const bool sCreated = ROCKSDB_NAMESPACE::AESBlob::TryCreate(
        sKey.data(),
        sKey.size(),
        ROCKSDB_NAMESPACE::AESBlob::BlobUsage::Key,
        sResult);
    OPENSSL_cleanse(sKey.data(), sKey.size());

    if (!sCreated) {
        return std::unexpected("Failed to create AES key blob");
    }

    return sResult;
}

/**
 * @brief Resolves the encryption key from CLI flags and the environment.
 *
 * Exactly one key source must be selected:
 * * `--plaintext`: no encryption (empty key blob);
 * * `--key-file <path>`: passphrase read from a file;
 * * `ROCKSDB_EP_QUEUE_KEY`: passphrase read once from the environment.
 *
 * The environment variable is always consumed and removed if present, even
 * when it is not selected, to avoid leaking it.
 *
 * @param[in] aPlaintext Whether `--plaintext` was requested.
 * @param[in] aKeyFile   Value of `--key-file` (empty if not provided).
 *
 * @return AES key blob (empty for plaintext) or an error message.
 */
inline std::expected<ROCKSDB_NAMESPACE::AESBlob, std::string> ResolveQueueKey(
    const bool aPlaintext,
    const std::string& aKeyFile)
{
    auto sEnvResult = TakeEnvironmentKey();
    if (!sEnvResult) {
        return std::unexpected(sEnvResult.error());
    }

    std::optional<std::string>& sEnvKey = *sEnvResult;

    if (aPlaintext) {
        if (!aKeyFile.empty()) {
            if (sEnvKey.has_value()) {
                SecureWipe(*sEnvKey);
            }
            return std::unexpected("Options --plaintext and --key-file are mutually exclusive");
        }
        if (sEnvKey.has_value()) {
            SecureWipe(*sEnvKey);
            return std::unexpected(std::string("Option --plaintext cannot be used when ") +
                                   KeyEnvironmentVariable + " is set");
        }
        return ROCKSDB_NAMESPACE::AESBlob{};
    }

    if (!aKeyFile.empty()) {
        if (sEnvKey.has_value()) {
            SecureWipe(*sEnvKey);
            return std::unexpected(std::string("Option --key-file cannot be used when ") +
                                   KeyEnvironmentVariable + " is set");
        }
        auto sContent = ReadKeyFile(aKeyFile);
        if (!sContent) {
            return std::unexpected(sContent.error());
        }
        auto sDerived = DeriveKey(*sContent);
        SecureWipe(*sContent);
        return sDerived;
    }

    if (sEnvKey.has_value()) {
        std::string sPassphrase = std::move(*sEnvKey);
        auto sDerived = DeriveKey(sPassphrase);
        SecureWipe(sPassphrase);
        return sDerived;
    }

    return std::unexpected(std::string("No encryption key provided: use --key-file, ") +
                           KeyEnvironmentVariable + " or --plaintext");
}

/**
 * @brief Builds queue options shared by both applications.
 *
 * Sets `payloadVersion` to `PersistenceQueueMessage::PayloadVersion` and keeps
 * the default compression and encryption provider options.
 *
 * @return Queue options ready for `PersistentQueue::create()`.
 */
inline PersistentQueueOptions MakeQueueOptions()
{
    PersistentQueueOptions sOptions;
    sOptions.payloadVersion = PersistenceQueueMessage::PayloadVersion;
    return sOptions;
}

} // namespace QueueApp
