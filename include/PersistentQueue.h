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

namespace PersistentQueueLimits
{
//
// Note: according to https://github.com/facebook/rocksdb/wiki/RocksDB-FAQ
//       Q: What's the maximum key and value sizes supported?
//       A: In general, RocksDB is not designed for large keys.
//          The maximum recommended sizes for key and value are 8MB and 3GB
//          respectively.
constexpr std::size_t RocksDBMaxRawDataSize = 3 * 1024u * 1024u * 1024u;

//
// Note: as we are planning to use AES encryption algorithm it is recommended
//       to use AES_BLOCK_SIZE (16 bytes) as possible alignment value;
//       the alignment eaual to 1 can be used if no encryption facility is activated:
//       the key blob passed is empty (see constructor below)
constexpr std::size_t RecomendedAlignment = 16;
}

template <typename S, typename T>
concept ValidSerializer = requires(S aS,
                                   const T& aValue,
                                   const std::size_t aAlignment,
                                   std::size_t& aBufferSize)
{
    { aS(aValue, aAlignment, aBufferSize) } -> std::convertible_to<std::unique_ptr<char[]>>;
};

template <typename D, typename T>
concept ValidDeserializer = requires(D aD,
                                     const void* aRawData,
                                     const std::size_t aRawDataSize,
                                     const std::size_t aAlignment,
                                     T& aValue)
{
    { aD(aRawData, aRawDataSize, aAlignment, aValue) } -> std::convertible_to<bool>;
};

template <typename T,
          typename Serializer,
          typename Deserializer,
          std::size_t MaxRawDataSize = PersistentQueueLimits::RocksDBMaxRawDataSize,
          std::size_t AlgnmentValue = 1>
requires ValidSerializer<Serializer, T> && ValidDeserializer<Deserializer, T>
class PersistentQueue
{
public:
    using Value_t = T;
    using Serializer_t = Serializer;
    using Deserializer_t = Deserializer;
    using Key_t = std::uint64_t;

    static constexpr std::size_t QueueMaxElementSize = MaxRawDataSize;
    static constexpr std::size_t DataAlignment = AlgnmentValue;

public:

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

    bool empty() const {
        return head_ >= tail_;
    }

    Key_t size() const {
        if (head_ < tail_) {
            return tail_ - head_;
        }
        return 0;
    }

private:

    static constexpr char HeadCounterKey[] = "meta:HEAD";
    static constexpr char TailCounterKey[] = "meta:TAIL";

    //
    // Keys for stored values
    static std::string makeKey(const Key_t aKeyVal) {
        return std::format("queue:{:020}", aKeyVal);
    }

    //
    // Put counter values (HEAD/TAIL)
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

    //
    // Get counter value (HEAD/TAIL)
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

    std::filesystem::path dbFile_;
    std::unique_ptr<rocksdb::DB> db_;
    Key_t head_ = 1;
    Key_t tail_ = 1;
};
