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

struct PersistenceQueueMessage
{
    std::string field1_;
    std::string field2_;
    std::size_t field3_;
    double field4_;
    std::int16_t field5_;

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

class PersistenceQueueMessageSerializer
{
public:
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

class PersistenceQueueMessageDeserializer
{
public:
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
