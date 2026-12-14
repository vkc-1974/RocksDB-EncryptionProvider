#pragma once

#include <memory>
#include <string>
#include <sstream>
#include <cstring>
#include <boost/archive/binary_oarchive.hpp>
#include <boost/archive/binary_iarchive.hpp>
#include <boost/serialization/serialization.hpp>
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
     *
     * @note The second parameter is the Boost archive version; it is unused.
     */
    template <class Archive>
    void serialize(Archive& aArchive, const unsigned int /* aVersion */)
    {
        aArchive & field1_;
        aArchive & field2_;
        aArchive & field3_;
        aArchive & field4_;
        aArchive & field5_;
    }
};

/**
 * @brief Serializes `PersistenceQueueMessage` for `PersistentQueue`.
 *
 * Satisfies `ValidSerializer<PersistenceQueueMessageSerializer,
 * PersistenceQueueMessage>`: writes a Boost binary archive, pads the stream to
 * @p aAlignment and copies the bytes into a heap buffer.
 */
class PersistenceQueueMessageSerializer
{
public:
    /**
     * @brief Serializes a message into a binary, aligned buffer.
     *
     * @param[in]     aValue     Message to serialize.
     * @param[in]     aAlignment Alignment in bytes applied to the payload.
     * @param[in,out] aBufferSize On input: capacity limit; on output: actual
     *                           payload size.
     *
     * @return Owning pointer to the serialized bytes, or an empty pointer if
     *         the payload does not fit into @p aBufferSize.
     */
    std::unique_ptr<char[]> operator()(const PersistenceQueueMessage& aValue,
                                     const std::size_t aAlignment,
                                     std::size_t& aBufferSize)
    {
        std::unique_ptr<char[]> sResultBuffer;
        std::stringstream sStream;
        boost::archive::binary_oarchive sOut(sStream);
        sOut << aValue;
        utils::alignStream(sStream, aAlignment);
        const std::size_t sMaxSize = sStream.str().size();
        if (sMaxSize > aBufferSize) {
            return sResultBuffer;
        }
        sResultBuffer = std::make_unique<char[]>(sMaxSize);
        char* sPtr = sResultBuffer.get();
        std::memcpy(sPtr, sStream.str().data(), sMaxSize);
        aBufferSize = sMaxSize;
        return sResultBuffer;
    }
};

/**
 * @brief Deserializes `PersistenceQueueMessage` for `PersistentQueue`.
 *
 * Satisfies `ValidDeserializer<PersistenceQueueMessageDeserializer,
 * PersistenceQueueMessage>`: restores a message from a Boost binary archive.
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
     *                          multiple of it.
     * @param[out] aValue       Message to restore.
     *
     * @return `true` on success, `false` if the size is not aligned or the
     *         archive cannot be read (the exception is propagated in the
     *         latter case).
     */
    bool operator()(const void* aRawData,
                    const std::size_t aRawDataSize,
                    const std::size_t aAlignment,
                    PersistenceQueueMessage& aValue)
    {
        if (aRawDataSize % aAlignment != 0) {
            return false;
        }
        std::stringstream sInputStream(std::string(reinterpret_cast<const char*>(aRawData),
                                                    aRawDataSize));
        boost::archive::binary_iarchive sIn(sInputStream);
        sIn >> aValue;
        return true;
    }
};
