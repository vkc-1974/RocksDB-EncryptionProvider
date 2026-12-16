#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <boost/archive/binary_iarchive.hpp>
#include <boost/archive/binary_oarchive.hpp>
#include <boost/serialization/serialization.hpp>
#include <boost/serialization/version.hpp>
#include "BaseTypes.h"
#include "BaseUtils.h"
#include "PersistentQueue.h"

/**
 * @file PersistenceQueueMessage.h
 * @brief Example queue element (`PersistenceQueueMessage`) together with a
 *        Boost.Serialization-based serializer and deserializer which satisfy
 *        the `PersistentQueue` concepts.
 *
 * The file is an application-level example of how `PersistentQueue` is meant
 * to be used: the message is a plain aggregate serialized into a binary Boost
 * archive, padded to the queue alignment.
 */

/**
 * @brief Example element of the persistent FIFO queue.
 *
 * A plain aggregate with a Boost.Serialization `serialize()` member, so it can
 * be stored in a `PersistentQueue` through `PersistenceQueueMessageSerializer`
 * and restored with `PersistenceQueueMessageDeserializer`.
 */
struct PersistenceQueueMessage
{
    /// @brief Current serialized payload format version.
    static constexpr unsigned int PayloadVersion = 1;

    /// @brief Arbitrary text field.
    std::string field1_;

    /// @brief Arbitrary text field.
    std::string field2_;

    /// @brief Arbitrary unsigned field.
    std::size_t field3_;

    /// @brief Arbitrary floating-point field.
    double field4_;

    /// @brief Arbitrary 16-bit signed field.
    std::int16_t field5_;

    /**
     * @brief Serializes/deserializes the message with Boost.Serialization.
     *
     * @tparam Archive Boost archive type.
     * @param[in,out] aArchive Archive to write to or read from.
     * @param[in]     aVersion Boost class version supplied by the archive.
     *
     * @throws std::runtime_error when loading an archive whose payload
     *         version is missing (`0`), newer than `PayloadVersion`, or an
     *         older version without a registered migration.
     *
     * @note The payload version is mandatory: archives without version
     *       information are rejected as incompatible/corrupted data. A future
     *       migration hook for older versioned formats belongs before the
     *       version check.
     */
    template <class Archive>
    void serialize(Archive& aArchive, const unsigned int aVersion)
    {
        if constexpr (Archive::is_loading::value) {
            if (aVersion == 0) {
                throw std::runtime_error(
                    "[PersistenceQueueMessage] Missing payload version in serialized archive");
            }
            if (aVersion > PayloadVersion) {
                throw std::runtime_error(
                    "[PersistenceQueueMessage] Unsupported newer payload version");
            }
            if (aVersion < PayloadVersion) {
                throw std::runtime_error(
                    "[PersistenceQueueMessage] Unsupported older payload version");
            }
        } else {
            (void)aVersion;
        }

        aArchive & field1_;
        aArchive & field2_;
        aArchive & field3_;
        aArchive & field4_;
        aArchive & field5_;
    }
};

BOOST_CLASS_VERSION(PersistenceQueueMessage, PersistenceQueueMessage::PayloadVersion)

/**
 * @brief Serializes `PersistenceQueueMessage` for `PersistentQueue`.
 *
 * Satisfies `ValidSerializer<PersistenceQueueMessageSerializer,
 * PersistenceQueueMessage>`: writes a Boost binary archive, pads the stream to
 * @p aAlignment and copies the bytes into a heap buffer. Exceptions thrown by
 * Boost.Serialization or stream operations are converted to a null result.
 */
class PersistenceQueueMessageSerializer
{
public:
    /**
     * @brief Serializes a message into a binary, aligned buffer.
     *
     * @param[in]     aValue     Message to serialize.
     * @param[in]     aAlignment Alignment in bytes applied to the payload;
     *                           must be greater than zero.
     * @param[in,out] aBufferSize On input: capacity limit; on output: actual
     *                           payload size.
     *
     * @return Owning pointer to the serialized bytes, or an empty pointer if
     *         the payload does not fit into @p aBufferSize, the alignment is
     *         zero or serialization fails.
     */
    std::unique_ptr<char[]> operator()(const PersistenceQueueMessage& aValue,
                                       const std::size_t aAlignment,
                                       std::size_t& aBufferSize)
    {
        if (aAlignment == 0) {
            return nullptr;
        }

        try {
            std::stringstream sStream;
            {
                boost::archive::binary_oarchive sOut(sStream);
                sOut << aValue;
            }
            utils::alignStream(sStream, aAlignment);

            const std::string sSerialized = std::move(sStream).str();
            const std::size_t sSize = sSerialized.size();
            if (sSize == 0 || sSize > aBufferSize) {
                return nullptr;
            }

            std::unique_ptr<char[]> sResultBuffer = std::make_unique<char[]>(sSize);
            std::memcpy(sResultBuffer.get(), sSerialized.data(), sSize);
            aBufferSize = sSize;
            return sResultBuffer;
        } catch (const boost::archive::archive_exception&) {
            return nullptr;
        } catch (const std::exception&) {
            return nullptr;
        } catch (...) {
            return nullptr;
        }
    }
};

/**
 * @brief Deserializes `PersistenceQueueMessage` for `PersistentQueue`.
 *
 * Satisfies `ValidDeserializer<PersistenceQueueMessageDeserializer,
 * PersistenceQueueMessage>`: restores a message from a Boost binary archive.
 * Exceptions thrown by Boost.Serialization or our version validation are
 * converted to `false`.
 */
class PersistenceQueueMessageDeserializer
{
public:
    /**
     * @brief Deserializes a message from a binary buffer.
     *
     * @param[in]  aRawData     Serialized bytes.
     * @param[in]  aRawDataSize Number of bytes in @p aRawData.
     * @param[in]  aAlignment   Expected payload alignment; the size must be a
     *                          multiple of it and must be greater than zero.
     * @param[out] aValue       Message to restore; untouched on failure.
     *
     * @return `true` on success, `false` if the buffer is empty/null, the size
     *         is not aligned, the payload version is missing/unsupported or the
     *         archive cannot be read.
     */
    bool operator()(const void* aRawData,
                    const std::size_t aRawDataSize,
                    const std::size_t aAlignment,
                    PersistenceQueueMessage& aValue)
    {
        if (aRawData == nullptr || aAlignment == 0 ||
            aRawDataSize == 0 || aRawDataSize % aAlignment != 0) {
            return false;
        }

        try {
            std::string sInput(static_cast<const char*>(aRawData), aRawDataSize);
            std::stringstream sInputStream(std::move(sInput));
            boost::archive::binary_iarchive sIn(sInputStream);
            PersistenceQueueMessage sResult;
            sIn >> sResult;
            aValue = std::move(sResult);
            return true;
        } catch (const boost::archive::archive_exception&) {
            return false;
        } catch (const std::exception&) {
            return false;
        } catch (...) {
            return false;
        }
    }
};
