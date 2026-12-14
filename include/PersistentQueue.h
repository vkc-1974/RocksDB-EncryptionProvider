#pragma once

#include <concepts>
#include <memory>
#include <iostream>
#include <string>
#include <sstream>
#include <iomanip>
#include <stdexcept>
#include <filesystem>
#include <spdlog/spdlog.h>
#include <rocksdb/db.h>
#include "AES_CTR_EncryptionProvider.h"

/**
 * @file PersistentQueue.h
 * @brief Persistent FIFO queue on top of RocksDB with optional on-disk
 *        encryption.
 *
 * The queue stores serialized values in a RocksDB database; FIFO order is
 * maintained by two monotonic counters (`HEAD` and `TAIL`) kept in the same
 * database. A value is produced with `enqueue()`, inspected with `get()` and
 * removed with `pop()`.
 */

/**
 * @brief Compile-time limits of `PersistentQueue`.
 */
namespace PersistentQueueLimits
{
///
/// @brief Hard upper bound for a single serialized queue element (3 GiB).
///
/// According to the RocksDB FAQ (https://github.com/facebook/rocksdb/wiki/RocksDB-FAQ)
/// RocksDB is not designed for large keys: the maximum recommended sizes for
/// key and value are 8 MB and 3 GB respectively.
///
constexpr std::size_t RocksDBMaxRawDataSize = 3 * 1024u * 1024u * 1024u;

///
/// @brief Recommended data alignment for encrypted queues (16 bytes).
///
/// As AES works with `AES_BLOCK_SIZE` (16 bytes) blocks, this value is the
/// recommended alignment when encryption is enabled; an alignment of 1 can be
/// used when no encryption facility is activated (an empty key blob is passed
/// to the queue constructor).
///
constexpr std::size_t RecomendedAlignment = 16;
} // namespace PersistentQueueLimits

/**
 * @brief Validates a queue element serializer.
 *
 * A serializer must be callable as `aS(aValue, aAlignment, aBufferSize)` and
 * return `std::unique_ptr<char[]>` with the serialized bytes; the referenced
 * `aBufferSize` is updated by the serializer to the actual number of bytes.
 *
 * @tparam S Serializer type.
 * @tparam T Queue element type.
 */
template <typename S, typename T>
concept ValidSerializer = requires(S aS,
                                   const T& aValue,
                                   const std::size_t aAlignment,
                                   std::size_t& aBufferSize)
{
    { aS(aValue, aAlignment, aBufferSize) } -> std::convertible_to<std::unique_ptr<char[]>>;
};

/**
 * @brief Validates a queue element deserializer.
 *
 * A deserializer must be callable as `aD(aRawData, aRawDataSize, aAlignment,
 * aValue)` and return `bool`: `true` on success, `false` on malformed input.
 *
 * @tparam D Deserializer type.
 * @tparam T Queue element type.
 */
template <typename D, typename T>
concept ValidDeserializer = requires(D aD,
                                     const void* aRawData,
                                     const std::size_t aRawDataSize,
                                     const std::size_t aAlignment,
                                     T& aValue)
{
    { aD(aRawData, aRawDataSize, aAlignment, aValue) } -> std::convertible_to<bool>;
};

/**
 * @brief Persistent FIFO queue backed by RocksDB.
 *
 * Values of type `T` are serialized with `Serializer`, stored in RocksDB with
 * keys `queue:{HEAD..TAIL}` and deserialized with `Deserializer`. The counters
 * are persisted in the same database under `meta:HEAD` / `meta:TAIL`.
 *
 * Typical consumer loop:
 * @code
 * T sValue;
 * while (sQueue.get(sValue)) {
 *     process(sValue);
 *     sQueue.pop();
 * }
 * @endcode
 *
 * @par Delivery semantics
 * `get()` does **not** remove the element, `pop()` does. If the process dies
 * between the two calls the element is delivered again after restart (at
 * least once delivery). `pop()` must only be called after the element is
 * successfully processed.
 *
 * @par Persistence
 * Every write (`enqueue()`, `pop()`, counter updates) is performed with
 * `WriteOptions::sync = true`, so an acknowledged operation survives a crash.
 * This costs throughput but keeps the FIFO state consistent. The destructor
 * flushes the database and synchronises the WAL.
 *
 * @par Encryption
 * If a non-empty master key is passed to the constructor, the RocksDB
 * environment is wrapped with `AES_CTR_EncryptionProvider`, thus all files of
 * the database are encrypted with AES-CTR.
 *
 * @warning Not thread-safe: all methods must be called from a single thread.
 *
 * @tparam T              Queue element type (must be serializable).
 * @tparam Serializer     Serializer satisfying `ValidSerializer<Serializer, T>`.
 * @tparam Deserializer   Deserializer satisfying `ValidDeserializer<Deserializer, T>`.
 * @tparam MaxRawDataSize Upper bound for one serialized element in bytes.
 * @tparam AlgnmentValue  Alignment passed to the serializer/deserializer.
 */
template <typename T,
          typename Serializer,
          typename Deserializer,
          std::size_t MaxRawDataSize = PersistentQueueLimits::RocksDBMaxRawDataSize,
          std::size_t AlgnmentValue = 1>
requires ValidSerializer<Serializer, T> && ValidDeserializer<Deserializer, T>
class PersistentQueue
{
public:
    /// @brief Queue element type.
    using Value_t = T;

    /// @brief Serializer type used by the queue.
    using Serializer_t = Serializer;

    /// @brief Deserializer type used by the queue.
    using Deserializer_t = Deserializer;

    /// @brief Type of the FIFO position counters.
    using Key_t = std::uint64_t;

    /// @brief Maximum serialized element size (`MaxRawDataSize`).
    static constexpr std::size_t QueueMaxElementSize = MaxRawDataSize;

    /// @brief Alignment passed to the serializer/deserializer (`AlgnmentValue`).
    static constexpr std::size_t DataAlignment = AlgnmentValue;

public:

    /**
     * @brief Opens (or creates) the queue database.
     *
     * Opens the RocksDB database at @p aDBFile, loads the FIFO counters from
     * it and immediately persists them (so the database is created even for an
     * empty queue). If @p aKey is not empty, the database files are encrypted
     * with AES-CTR using @p aKey as the master key.
     *
     * @param[in] aDBFile Path to the RocksDB database directory.
     * @param[in] aKey    Master encryption key (16/24/32 bytes) or an empty
     *                    blob to disable encryption.
     *
     * @throws std::runtime_error if the key length is unsupported, the
     *         database cannot be opened or the counters cannot be persisted.
     */
    inline PersistentQueue(const std::filesystem::path& aDBFile,
                           const ROCKSDB_NAMESPACE::AESBlob& aKey)
        : dbFile_(aDBFile),
          db_(),
          head_(1),
          tail_(1)
    {
        ///// if (DataAlignment % ROCKSDB_NAMESPACE::AESBlockCipher::BlockSizeValue()) {
        /////     throw std::runtime_error(std::format("{0:s} Unexpected/unsupported data alignment, "
        /////                                          "[{1:d}] is passed but [{2:d}] is expected",
        /////                                          __FUNCTION__,
        /////                                          DataAlignment,
        /////                                          ROCKSDB_NAMESPACE::AESBlockCipher::BlockSizeValue()));
        ///// }

        rocksdb::Options sOptions;
        sOptions.create_if_missing = true;

        if (!aKey.empty()) {
            if (ROCKSDB_NAMESPACE::AESBlob::ValidateLength(aKey.getLength(),
                                                           ROCKSDB_NAMESPACE::AESBlob::BlobUsage::Key) == false) {
                throw std::runtime_error(std::format("{0:s} Unexpected/unsupported key length, "
                                                     "[{1:d}] is passed but",
                                                     __FUNCTION__,
                                                     aKey.getLength()));
            }
            auto sEncryptionProvider = std::make_shared<ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider>(aKey);
            auto sBaseEnv = ROCKSDB_NAMESPACE::Env::Default();
            auto sEncryptedEnv = ROCKSDB_NAMESPACE::NewEncryptedEnv(sBaseEnv, sEncryptionProvider);
            sOptions.env = sEncryptedEnv;
            ///// sOptions.env = ROCKSDB_NAMESPACE::Env::Default();
            sOptions.compression = rocksdb::kNoCompression;
        }

        //
        // Open RocksDB
        auto sStatus = rocksdb::DB::Open(sOptions, dbFile_.string(), &db_);
        if (!sStatus.ok()) {
             throw std::runtime_error(std::format("{0:s} rocksdb::DB::Open(\"{1:s}\") failed "
                                                 "due to the issue [{2:s}]",
                                                 __FUNCTION__,
                                                  dbFile_.string(),
                                                  sStatus.ToString()));
        }
        //
        // Load state from RocksDB
        loadCounters();
        //
        // Force to create the DB
        saveCounters();
    }

    /**
     * @brief Flushes the database and closes it.
     *
     * Issues a `Flush()` and `SyncWAL()` before releasing the database handle.
     *
     * @throws Nothing: errors from RocksDB flush are ignored.
     */
    inline ~PersistentQueue()
    {
        if (db_) {
            db_->Flush(rocksdb::FlushOptions());
            db_->SyncWAL();
            db_.reset();
        }
    }

    PersistentQueue(const PersistentQueue&) = delete;
    PersistentQueue(PersistentQueue&&) = delete;
    PersistentQueue& operator=(const PersistentQueue&) = delete;
    PersistentQueue& operator=(PersistentQueue&&) = delete;

    /**
     * @brief Appends an element to the tail of the queue.
     *
     * Serializes @p aValue and stores it with a synchronous write, then
     * persists the incremented `TAIL` counter.
     *
     * @param[in] aValue Element to enqueue.
     *
     * @return `true` on success, `false` if serialization or the RocksDB write
     *         failed (the element is not enqueued in this case).
     *
     * @note Logs a critical message via spdlog on failure.
     */
    bool enqueue(const Value_t& aValue)
    {
        std::size_t sBufferSize = QueueMaxElementSize;
        Serializer_t sSerializer{};
        sBufferSize = QueueMaxElementSize;
        std::unique_ptr<char[]> sResult = sSerializer(aValue,
                                                      DataAlignment,
                                                      sBufferSize);
        if (!sResult) {
            spdlog::critical("[{:s}] Serializer failed",
                             __FUNCTION__);
            return false;
        }
        //
        // Represent integer key value as `std::string`
        const std::string sStrKey = makeKey(tail_);
        //
        // Represent serialized reprezentation of `Value_t` data structure into `std::string`
        const std::string sStrValue(sResult.get(), sBufferSize);
        //
        // Using of `sync` write property set up to be sure FIFO queue is persistent
        // (well it can impact the performance but everything has its prise)
        rocksdb::WriteOptions sOptions;
        sOptions.sync = true;
        auto sStatus = db_->Put(sOptions, sStrKey, sStrValue);
        if (!sStatus.ok()) {
            spdlog::critical("[{:s}] rocksdb::DB::Put(\"{:s}\") failed due to the issue [{:s}]",
                             __FUNCTION__,
                             sStrKey,
                             sStatus.ToString());
            return false;
        }
        ++tail_;
        saveCounters();
        return true;
    }

    /**
     * @brief Reads (but does not remove) the element at the head of the queue.
     *
     * @param[out] aValue Receives the deserialized head element.
     *
     * @return `true` on success, `false` if the queue is empty, the RocksDB
     *         read failed or the stored value cannot be deserialized.
     *
     * @note The element stays in the queue until `pop()` is called; see the
     *       class-level note on at-least-once delivery.
     */
    bool get(Value_t& aValue)
    {
        if (empty()) {
            return false;
        }
        //
        // Represent integral key value as `std::string`
        std::string sStrKey = makeKey(head_);
        std::string sStrValue;
        //
        // Get the value from FIFO queue (represented in `std::string`)
        auto sStatus = db_->Get(rocksdb::ReadOptions(), sStrKey, &sStrValue);
        if (!sStatus.ok()) {
            spdlog::critical("[{:s}] rocksdb::DB::Get(\"{:s}\") failed due to the issue [{:s}]",
                             __FUNCTION__,
                             sStrKey,
                             sStatus.ToString());
            return false;
        }
        //
        // Translate the value from `std::string` into binary format
        const char* sBuffer = sStrValue.data();
        const std::size_t sBufferSize = sStrValue.size();
        //
        // Deserialize the data structure from binary blob
        Deserializer_t sDeserializer{};
        if (sDeserializer(sBuffer,
                          sBufferSize,
                          DataAlignment,
                          aValue) == false) {
            spdlog::critical("[{0:s}] Deserializer failed",
                             __FUNCTION__);
            return false;
        }
        return true;
    }

    /**
     * @brief Removes the element at the head of the queue.
     *
     * Deletes the head element and persists the incremented `HEAD` counter.
     *
     * @return `true` on success (including the case of an empty queue), `false`
     *         if the RocksDB delete failed.
     */
    bool pop()
    {
        if (empty()) {
            return true;
        }
        //
        // Represent integral key value as `std::string`
        const std::string sStrKey = makeKey(head_);
        auto sStatus = db_->Delete(rocksdb::WriteOptions(), sStrKey);
        if (!sStatus.ok()) {
            spdlog::critical("[{:s}] rocksdb::DB::Delete(\"{:s}\") failed due to the issue [{:s}]",
                             __FUNCTION__,
                             sStrKey,
                             sStatus.ToString());
            return false;
        }

        ++head_;
        saveCounters();
        return true;
    }

    /**
     * @brief Checks whether the queue is empty.
     *
     * @return `true` if there are no elements between `HEAD` and `TAIL`.
     */
    bool empty() const {
        return head_ >= tail_;
    }

    /**
     * @brief Returns the number of elements in the queue.
     *
     * @return `TAIL - HEAD`, or 0 for an empty queue.
     */
    Key_t size() const {
        if (head_ < tail_) {
            return tail_ - head_;
        }
        return 0;
    }

private:

    /// @brief RocksDB key of the head counter.
    static constexpr char HeadCounterKey[] = "meta:HEAD";

    /// @brief RocksDB key of the tail counter.
    static constexpr char TailCounterKey[] = "meta:TAIL";

    /**
     * @brief Builds a zero-padded RocksDB key for a queue position.
     *
     * @param[in] aKeyVal Queue position (`HEAD` or `TAIL` value).
     *
     * @return Key in the `queue:{:020}` format, lexicographically ordered.
     */
    static std::string makeKey(const Key_t aKeyVal) {
        return std::format("queue:{:020}", aKeyVal);
    }

    /**
     * @brief Persists the `HEAD` and `TAIL` counters (synchronous writes).
     *
     * @throws std::runtime_error if any of the writes fails.
     */
    void saveCounters() const
    {
        rocksdb::WriteOptions sOptions;
        sOptions.sync = true;
        const std::string sStrHead(reinterpret_cast<const char*>(&head_), sizeof(head_));
        const std::string sStrTail(reinterpret_cast<const char*>(&tail_), sizeof(tail_));
        auto sStatus = db_->Put(sOptions, HeadCounterKey, sStrHead);
        if (!sStatus.ok()) {
            throw std::runtime_error(std::format("{0:s} rocksdb::DB::Put(\"{1:s}\") failed due to the issue [{2:s}]",
                                                 __FUNCTION__,
                                                 HeadCounterKey,
                                                 sStatus.ToString()));
        }
        sStatus = db_->Put(sOptions, TailCounterKey, sStrTail);
        if (!sStatus.ok()) {
            throw std::runtime_error(std::format("{0:s} rocksdb::DB::Put(\"{1:s}\") failed due to the issue [{2:s}]",
                                                 __FUNCTION__,
                                                 TailCounterKey,
                                                 sStatus.ToString()));
        }
    }

    /**
     * @brief Loads the `HEAD` and `TAIL` counters from RocksDB.
     *
     * Missing counters (a fresh database) are ignored, leaving the current
     * values in place.
     *
     * @throws std::runtime_error if a read fails with an error other than
     *         "not found".
     *
     * @warning The counters are read with a raw `reinterpret_cast`, so the
     *          on-disk representation is platform-native (endianness and
     *          `uint64_t` width).
     */
    void loadCounters()
    {
        std::string sStrHead;
        std::string sStrTail;

        auto sStatus = db_->Get(rocksdb::ReadOptions(), HeadCounterKey, &sStrHead);
        if (!sStatus.ok()) {
            if (!sStatus.IsNotFound()) {
                throw std::runtime_error(std::format("{0:s} rocksdb::DB::Get(\"{1:s}\") failed due to the issue [{2:s}]",
                                                     __FUNCTION__,
                                                     HeadCounterKey,
                                                     sStatus.ToString()));
            }
        } else {
            head_ = *reinterpret_cast<Key_t*>(sStrHead.data());
        }

        sStatus = db_->Get(rocksdb::ReadOptions(), TailCounterKey, &sStrTail);
        if (!sStatus.ok()) {
            if (!sStatus.IsNotFound()) {
                throw std::runtime_error(std::format("{0:s} rocksdb::DB::Get(\"{1:s}\") failed due to the issue [{2:s}]",
                                                     __FUNCTION__,
                                                     TailCounterKey,
                                                     sStatus.ToString()));
            }
        } else {
            tail_ = *reinterpret_cast<Key_t*>(sStrTail.data());
        }
    }

    /// @brief Path to the RocksDB database directory.
    std::filesystem::path dbFile_;

    /// @brief Opened RocksDB handle.
    std::unique_ptr<rocksdb::DB> db_;

    /// @brief Position of the first (oldest) element.
    Key_t head_ = 1;

    /// @brief Position one past the last (newest) element.
    Key_t tail_ = 1;
};
