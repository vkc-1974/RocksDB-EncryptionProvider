#pragma once

#include <concepts>
#include <expected>
#include <memory>
#include <iostream>
#include <string>
#include <sstream>
#include <iomanip>
#include <cstdint>
#include <stdexcept>
#include <filesystem>
#include <spdlog/spdlog.h>
#include <rocksdb/db.h>
#include <rocksdb/write_batch.h>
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
 * @brief Compression algorithm applied to queue RocksDB data blocks.
 *
 * The selected algorithm is translated to the corresponding RocksDB
 * `CompressionType` in `PersistentQueue::create()`. Compression is independent
 * of the encryption provider: RocksDB compresses SST blocks before they are
 * passed to the file environment, so encrypted queues benefit from compression
 * as well.
 */
enum class PersistentQueueCompression: int
{
    None = 0, /**< No compression (`rocksdb::kNoCompression`). */
    Zlib = 1, /**< zlib/deflate compression (`rocksdb::kZlibCompression`). */
    Lz4 = 2,  /**< LZ4 fast compression (`rocksdb::kLZ4Compression`). */
    Zstd = 3  /**< Zstandard compression (`rocksdb::kZSTD`). */
};

/**
 * @brief Options used by `PersistentQueue::create()` when opening a queue.
 */
struct PersistentQueueOptions
{
    /**
     * @brief Compression applied to RocksDB SST blocks.
     *
     * Compression is enabled by default and does not depend on whether a
     * master encryption key is provided. If the RocksDB library linked into
     * the application was built without the selected compression algorithm,
     * `PersistentQueue::create()` fails with the RocksDB error status instead
     * of silently falling back to another algorithm.
     *
     * @note WAL and MANIFEST files are never compressed by RocksDB; only SST
     *       files are affected.
     */
    PersistentQueueCompression compression = PersistentQueueCompression::Zlib;
};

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
 * while (true) {
 *     const auto sResult = sQueue.fetch(sValue);
 *     if (sResult == Queue_t::FetchResult::Empty) {
 *         break;
 *     }
 *     if (sResult == Queue_t::FetchResult::Error) {
 *         // log and abort: retrying `fetch()` would just fail again
 *         break;
 *     }
 *     process(sValue);
 *     sQueue.pop();
 * }
 * @endcode
 *
 * @par Delivery semantics
 * `fetch()`/`get()` do **not** remove the element, `pop()` does. If the
 * process dies between the two calls the element is delivered again after
 * restart (at least once delivery). `pop()` must only be called after the
 * element is successfully processed.
 *
 * @par Persistence
 * Every operation is applied as a single `rocksdb::WriteBatch` with
 * `WriteOptions::sync = true`: `enqueue()` writes the value and both counters
 * atomically, `pop()` deletes the value and updates `HEAD` atomically. A crash
 * therefore cannot leave an element outside the counter range or a counter
 * pointing to a missing key. This costs throughput but keeps the FIFO state
 * consistent. The destructor flushes the database and synchronises the WAL.
 *
 * @par Counter format
 * `HEAD` and `TAIL` are stored as fixed-size 8-byte big-endian values, so the
 * on-disk representation does not depend on the platform. A counter with an
 * unexpected size is rejected as corruption.
 *
 * @par Encryption
 * If a non-empty master key is passed to `create()`, the RocksDB
 * environment is wrapped with `AES_CTR_EncryptionProvider`, thus all files of
 * the database are encrypted with AES-CTR.
 *
 * @par Compression
 * `PersistentQueueOptions::compression` is passed to RocksDB independently of
 * encryption (default `PersistentQueueCompression::Zlib`). RocksDB compresses
 * SST blocks before they reach the encryption provider, so compression works
 * for both plain and encrypted queues. WAL and MANIFEST files are not
 * compressed by RocksDB.
 *
 * @par File recycling
 * `create()` explicitly sets `recycle_log_file_num = 0`. The encryption
 * provider generates a fresh per-file key and IV only in `CreateNewPrefix()`,
 * i.e. when a new file is created; reusing a WAL file in place would reuse an
 * old header/key/IV and violate that invariant.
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

    /**
     * @brief Outcome of a non-destructive queue read (`fetch()`/`get()`).
     *
     * The distinction between an empty queue and a failed read/deserialization
     * lets a consumer stop on `Empty` and report/handle `Error` instead of
     * spinning forever on a corrupted element.
     */
    enum class FetchResult: int
    {
        Ok = 0,      /**< The head element was read and deserialized. */
        Empty = 1,   /**< There are no elements in the queue. */
        Error = 2    /**< The queue is closed, the RocksDB read failed or the stored value is malformed. */
    };

    /// @brief Maximum serialized element size (`MaxRawDataSize`).
    static constexpr std::size_t QueueMaxElementSize = MaxRawDataSize;

    /// @brief Alignment passed to the serializer/deserializer (`AlgnmentValue`).
    static constexpr std::size_t DataAlignment = AlgnmentValue;

public:

    /**
     * @brief Opens (or creates) the queue database without throwing.
     *
     * Opens the RocksDB database at @p aDBFile, loads the FIFO counters from
     * it and immediately persists them (so the database is created even for an
     * empty queue). If @p aKey is not empty, the database files are encrypted
     * with AES-CTR using @p aKey as the master key.
     *
     * @param[in] aDBFile  Path to the RocksDB database directory.
     * @param[in] aKey     Master encryption key (16/24/32 bytes) or an empty
     *                     blob to disable encryption.
     * @param[in] aOptions Queue options (compression algorithm). Defaults to
     *                     zlib compression enabled.
     *
     * @return `std::expected` holding the opened queue on success, or a
     *         human-readable error message if the key length is unsupported,
     *         the compression option is invalid or unsupported by the linked
     *         RocksDB, the database cannot be opened, the counters cannot be
     *         read or are malformed, or the counters cannot be persisted.
     *
     * @note No handle is left open on failure: the database is owned by a
     *       local pointer until every initialization step succeeds.
     */
    static std::expected<PersistentQueue, std::string> create(
        const std::filesystem::path& aDBFile,
        const ROCKSDB_NAMESPACE::AESBlob& aKey,
        const PersistentQueueOptions& aOptions = {});

    /**
     * @brief Flushes the database and synchronises the WAL.
     *
     * @return `true` on success, `false` if the flush or the WAL sync failed
     *         (errors are logged). A closed queue reports success.
     */
    bool flush()
    {
        if (!db_) {
            return true;
        }

        auto sStatus = db_->Flush(rocksdb::FlushOptions());
        if (!sStatus.ok()) {
            spdlog::critical("[{:s}] rocksdb::DB::Flush() failed due to the issue [{:s}]",
                             __FUNCTION__,
                             sStatus.ToString());
            return false;
        }

        sStatus = db_->SyncWAL();
        if (!sStatus.ok()) {
            spdlog::critical("[{:s}] rocksdb::DB::SyncWAL() failed due to the issue [{:s}]",
                             __FUNCTION__,
                             sStatus.ToString());
            return false;
        }

        return true;
    }

    /**
     * @brief Flushes and closes the database.
     *
     * After this call operations which need RocksDB (`enqueue()`, `get()`,
     * `pop()`) return `false`; `empty()`, `size()` and repeated `close()`
     * remain valid. The destructor calls `close()` automatically.
     */
    void close()
    {
        if (db_) {
            flush();
            db_.reset();
        }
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
        close();
    }

    PersistentQueue(const PersistentQueue&) = delete;
    PersistentQueue(PersistentQueue&&) noexcept = default;
    PersistentQueue& operator=(const PersistentQueue&) = delete;
    PersistentQueue& operator=(PersistentQueue&&) = delete;

    /**
     * @brief Appends an element to the tail of the queue.
     *
     * Serializes @p aValue and stores it together with the incremented `TAIL`
     * counter in a single synchronous `WriteBatch`. The value and both
     * counters therefore become visible atomically: a crash can never leave an
     * element outside the counter range or a counter pointing to a missing
     * element.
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
        if (!db_) {
            spdlog::critical("[{:s}] The queue is closed",
                             __FUNCTION__);
            return false;
        }

        Serializer_t sSerializer{};
        std::size_t sBufferSize = QueueMaxElementSize;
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
        // Note: the value and both counters are written in a single batch, so
        //       the queue state stays consistent even if the process crashes
        //       between WAL records. `sync` guarantees durability.
        const Key_t sNewTail = tail_ + 1;
        rocksdb::WriteBatch sBatch;
        sBatch.Put(sStrKey, sStrValue);
        sBatch.Put(HeadCounterKey, encodeCounter(head_));
        sBatch.Put(TailCounterKey, encodeCounter(sNewTail));

        rocksdb::WriteOptions sOptions;
        sOptions.sync = true;
        auto sStatus = db_->Write(sOptions, &sBatch);
        if (!sStatus.ok()) {
            spdlog::critical("[{:s}] rocksdb::DB::Write(\"{:s}\") failed due to the issue [{:s}]",
                             __FUNCTION__,
                             sStrKey,
                             sStatus.ToString());
            return false;
        }
        tail_ = sNewTail;
        return true;
    }

    /**
     * @brief Reads (but does not remove) the element at the head of the queue.
     *
     * Unlike `get()`, the result distinguishes an empty queue (`Empty`) from
     * a failure (`Error`: closed queue, RocksDB read failure or malformed
     * stored value). A consumer must not retry `fetch()` on the same element
     * after `Error`: the outcome would not change.
     *
     * @param[out] aValue Receives the deserialized head element on `Ok`.
     *
     * @return `FetchResult::Ok` on success, `FetchResult::Empty` if the queue
     *         is empty, `FetchResult::Error` on a closed queue, a RocksDB read
     *         failure or a deserialization failure (logged with spdlog).
     *
     * @note The element stays in the queue until `pop()` is called; see the
     *       class-level note on at-least-once delivery.
     */
    FetchResult fetch(Value_t& aValue)
    {
        if (!db_) {
            spdlog::critical("[{:s}] The queue is closed",
                             __FUNCTION__);
            return FetchResult::Error;
        }

        if (empty()) {
            return FetchResult::Empty;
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
            return FetchResult::Error;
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
            return FetchResult::Error;
        }
        return FetchResult::Ok;
    }

    /**
     * @brief Reads (but does not remove) the element at the head of the queue.
     *
     * Compatibility wrapper around `fetch()`: returns `true` only for
     * `FetchResult::Ok`. Use `fetch()` when an empty queue must be
     * distinguished from a read/deserialization error.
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
        return fetch(aValue) == FetchResult::Ok;
    }

    /**
     * @brief Removes the element at the head of the queue.
     *
     * Deletes the head element and persists the incremented `HEAD` counter in
     * a single synchronous `WriteBatch`, so a crash cannot leave the counter
     * pointing to an already deleted key.
     *
     * @return `true` on success (including the case of an empty queue), `false`
     *         if the RocksDB write failed.
     */
    bool pop()
    {
        if (!db_) {
            spdlog::critical("[{:s}] The queue is closed",
                             __FUNCTION__);
            return false;
        }

        if (empty()) {
            return true;
        }
        //
        // Represent integral key value as `std::string`
        const std::string sStrKey = makeKey(head_);
        const Key_t sNewHead = head_ + 1;

        rocksdb::WriteBatch sBatch;
        sBatch.Delete(sStrKey);
        sBatch.Put(HeadCounterKey, encodeCounter(sNewHead));

        rocksdb::WriteOptions sOptions;
        sOptions.sync = true;
        auto sStatus = db_->Write(sOptions, &sBatch);
        if (!sStatus.ok()) {
            spdlog::critical("[{:s}] rocksdb::DB::Write(\"{:s}\") failed due to the issue [{:s}]",
                             __FUNCTION__,
                             sStrKey,
                             sStatus.ToString());
            return false;
        }

        head_ = sNewHead;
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

    /// @brief Constructs a closed queue; used internally by `create()`.
    PersistentQueue() = default;

    /**
     * @brief Translates a public compression option to RocksDB's enum.
     *
     * @param[in]  aCompression Public queue compression option.
     * @param[out] aResult      RocksDB compression type on success; untouched
     *                          on failure.
     *
     * @return `true` if @p aCompression is a known option, `false` otherwise.
     */
    static bool toRocksDBCompression(const PersistentQueueCompression aCompression,
                                     rocksdb::CompressionType& aResult)
    {
        switch (aCompression) {
            case PersistentQueueCompression::None:
                aResult = rocksdb::kNoCompression;
                return true;
            case PersistentQueueCompression::Zlib:
                aResult = rocksdb::kZlibCompression;
                return true;
            case PersistentQueueCompression::Lz4:
                aResult = rocksdb::kLZ4Compression;
                return true;
            case PersistentQueueCompression::Zstd:
                aResult = rocksdb::kZSTD;
                return true;
        }

        return false;
    }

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
     * @brief Encodes a counter as an 8-byte big-endian string.
     *
     * @param[in] aValue Counter value.
     *
     * @return Fixed-size string with the big-endian representation.
     */
    static std::string encodeCounter(const Key_t aValue)
    {
        std::string sResult(sizeof(Key_t), '\0');

        for (std::size_t sIdx = 0; sIdx < sizeof(Key_t); ++sIdx) {
            const std::size_t sShift = 8 * (sizeof(Key_t) - 1 - sIdx);
            sResult[sIdx] = static_cast<char>((aValue >> sShift) & 0xFF);
        }

        return sResult;
    }

    /**
     * @brief Decodes a counter from its 8-byte big-endian representation.
     *
     * @param[in]  aData  Stored counter bytes.
     * @param[out] aValue Decoded counter; untouched on failure.
     *
     * @return `true` if @p aData has the expected size, `false` otherwise.
     */
    static bool decodeCounter(const std::string& aData, Key_t& aValue)
    {
        if (aData.size() != sizeof(Key_t)) {
            return false;
        }

        Key_t sValue = 0;
        for (const char sChar: aData) {
            sValue = (sValue << 8) | static_cast<unsigned char>(sChar);
        }
        aValue = sValue;

        return true;
    }

    /**
     * @brief Persists the `HEAD` and `TAIL` counters atomically.
     *
     * Used while initializing a fresh database.
     *
     * @param[in]  aDB     Opened RocksDB handle.
     * @param[in]  aHead   Head counter value.
     * @param[in]  aTail   Tail counter value.
     * @param[out] aError  Error message set on failure.
     *
     * @return `true` on success, `false` if the write fails.
     */
    static bool saveCounters(rocksdb::DB& aDB,
                             const Key_t aHead,
                             const Key_t aTail,
                             std::string& aError)
    {
        rocksdb::WriteBatch sBatch;
        sBatch.Put(HeadCounterKey, encodeCounter(aHead));
        sBatch.Put(TailCounterKey, encodeCounter(aTail));

        rocksdb::WriteOptions sOptions;
        sOptions.sync = true;
        auto sStatus = aDB.Write(sOptions, &sBatch);
        if (!sStatus.ok()) {
            aError = std::format("[{0:s}] rocksdb::DB::Write(\"{1:s}\"/\"{2:s}\") failed due to the issue [{3:s}]",
                                 __FUNCTION__,
                                 HeadCounterKey,
                                 TailCounterKey,
                                 sStatus.ToString());
            return false;
        }

        return true;
    }

    /**
     * @brief Loads the `HEAD` and `TAIL` counters from RocksDB.
     *
     * Missing counters (a fresh database) are ignored, leaving the output
     * values in place. Counters are decoded from a fixed-size big-endian
     * representation, so the on-disk format does not depend on the platform
     * endianness.
     *
     * @param[in]  aDB     Opened RocksDB handle.
     * @param[out] aHead   Decoded head counter; untouched on failure.
     * @param[out] aTail   Decoded tail counter; untouched on failure.
     * @param[out] aError  Error message set on failure.
     *
     * @return `true` on success, `false` if a read fails with an error other
     *         than "not found" or if a stored counter has an unexpected size.
     */
    static bool loadCounters(rocksdb::DB& aDB,
                             Key_t& aHead,
                             Key_t& aTail,
                             std::string& aError)
    {
        std::string sStrHead;
        std::string sStrTail;

        auto sStatus = aDB.Get(rocksdb::ReadOptions(), HeadCounterKey, &sStrHead);
        if (!sStatus.ok()) {
            if (!sStatus.IsNotFound()) {
                aError = std::format("[{0:s}] rocksdb::DB::Get(\"{1:s}\") failed due to the issue [{2:s}]",
                                     __FUNCTION__,
                                     HeadCounterKey,
                                     sStatus.ToString());
                return false;
            }
        } else if (!decodeCounter(sStrHead, aHead)) {
            aError = std::format("[{0:s}] malformed \"{1:s}\" counter, expected [{2:d}] bytes but got [{3:d}]",
                                 __FUNCTION__,
                                 HeadCounterKey,
                                 sizeof(Key_t),
                                 sStrHead.size());
            return false;
        }

        sStatus = aDB.Get(rocksdb::ReadOptions(), TailCounterKey, &sStrTail);
        if (!sStatus.ok()) {
            if (!sStatus.IsNotFound()) {
                aError = std::format("[{0:s}] rocksdb::DB::Get(\"{1:s}\") failed due to the issue [{2:s}]",
                                     __FUNCTION__,
                                     TailCounterKey,
                                     sStatus.ToString());
                return false;
            }
        } else if (!decodeCounter(sStrTail, aTail)) {
            aError = std::format("[{0:s}] malformed \"{1:s}\" counter, expected [{2:d}] bytes but got [{3:d}]",
                                 __FUNCTION__,
                                 TailCounterKey,
                                 sizeof(Key_t),
                                 sStrTail.size());
            return false;
        }

        return true;
    }

    /// @brief Opened RocksDB handle.
    std::unique_ptr<rocksdb::DB> db_;

    /// @brief Position of the first (oldest) element.
    Key_t head_ = 1;

    /// @brief Position one past the last (newest) element.
    Key_t tail_ = 1;
};

/**
 * @brief Opens (or creates) a persistent FIFO queue.
 *
 * See `PersistentQueue::create()` for the parameters and error conditions.
 *
 * @tparam T               Queue element type.
 * @tparam Serializer      Serializer type.
 * @tparam Deserializer    Deserializer type.
 * @tparam MaxRawDataSize  Maximum serialized element size.
 * @tparam AlgnmentValue   Alignment passed to serializer/deserializer.
 */
template <typename T,
          typename Serializer,
          typename Deserializer,
          std::size_t MaxRawDataSize,
          std::size_t AlgnmentValue>
requires ValidSerializer<Serializer, T> && ValidDeserializer<Deserializer, T>
std::expected<PersistentQueue<T, Serializer, Deserializer, MaxRawDataSize, AlgnmentValue>, std::string>
PersistentQueue<T, Serializer, Deserializer, MaxRawDataSize, AlgnmentValue>::create(
    const std::filesystem::path& aDBFile,
    const ROCKSDB_NAMESPACE::AESBlob& aKey,
    const PersistentQueueOptions& aOptions)
{
    if (!aKey.empty() &&
        ROCKSDB_NAMESPACE::AESBlob::ValidateLength(aKey.getLength(),
                                                   ROCKSDB_NAMESPACE::AESBlob::BlobUsage::Key) == false) {
        return std::unexpected(std::format("[{0:s}] Unsupported key length [{1:d}]",
                                           __FUNCTION__,
                                           aKey.getLength()));
    }

    rocksdb::CompressionType sCompression = rocksdb::kNoCompression;
    if (toRocksDBCompression(aOptions.compression, sCompression) == false) {
        return std::unexpected(std::format("[{0:s}] Unsupported compression option [{1:d}]",
                                           __FUNCTION__,
                                           static_cast<int>(aOptions.compression)));
    }

    rocksdb::Options sOptions;
    sOptions.create_if_missing = true;
    //
    // Note: every logical file must be created from scratch because the
    //       encryption provider generates a fresh file key and IV only in
    //       `CreateNewPrefix()`. Reusing a WAL file in place would reuse its
    //       old header/key/IV, so WAL recycling is explicitly disabled.
    sOptions.recycle_log_file_num = 0;
    sOptions.compression = sCompression;

    if (!aKey.empty()) {
        auto sEncryptionProvider = std::make_shared<ROCKSDB_NAMESPACE::AES_CTR_EncryptionProvider>(aKey);
        auto sBaseEnv = ROCKSDB_NAMESPACE::Env::Default();
        auto sEncryptedEnv = ROCKSDB_NAMESPACE::NewEncryptedEnv(sBaseEnv, sEncryptionProvider);
        sOptions.env = sEncryptedEnv;
    }

    //
    // Open RocksDB into a local handle, so every failure returns without
    // leaving an open database behind
    std::unique_ptr<rocksdb::DB> sDB;
    auto sStatus = rocksdb::DB::Open(sOptions, aDBFile.string(), &sDB);
    if (!sStatus.ok()) {
        return std::unexpected(std::format("[{0:s}] rocksdb::DB::Open(\"{1:s}\") failed due to the issue [{2:s}]",
                                           __FUNCTION__,
                                           aDBFile.string(),
                                           sStatus.ToString()));
    }

    Key_t sHead = 1;
    Key_t sTail = 1;
    std::string sError;

    if (loadCounters(*sDB, sHead, sTail, sError) == false) {
        return std::unexpected(std::move(sError));
    }

    if (saveCounters(*sDB, sHead, sTail, sError) == false) {
        return std::unexpected(std::move(sError));
    }

    PersistentQueue sQueue;
    sQueue.db_ = std::move(sDB);
    sQueue.head_ = sHead;
    sQueue.tail_ = sTail;

    return sQueue;
}
