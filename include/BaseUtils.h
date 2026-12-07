#pragma once
#include <chrono>
#include <iostream>
#include <sstream>
#include <ctime>
#include <iomanip>
#include <boost/serialization/serialization.hpp>
#include <boost/serialization/string.hpp>
#include <boost/serialization/vector.hpp>
#include "BaseTypes.h"

namespace utils
{
inline void alignStream(std::stringstream& aStream,
                        const std::size_t aAlignment)
{
    const std::size_t sCurrentSize = aStream.str().size();
    const std::size_t sPadding = (aAlignment - (sCurrentSize % aAlignment)) % aAlignment;
    for (size_t sIdx = 0; sIdx < sPadding; sIdx++) {
        aStream.put(0);
    }
}

inline std::string toISO8601UTC(const utils::time_point_t& aTPoint)
{
    auto sT = std::chrono::system_clock::to_time_t(aTPoint);
    std::tm sTM = *std::gmtime(&sT);
    std::ostringstream sOStream;
    sOStream << std::put_time(&sTM, "%Y-%m-%dT%H:%M:%SZ");
    return sOStream.str();
}

inline utils::time_point_t fromISO8601UTC(const std::string& aISOStr)
{
    std::tm sTM = {};
    std::istringstream sIStream(aISOStr);
    sIStream >> std::get_time(&sTM, "%Y-%m-%dT%H:%M:%SZ");
    if (sIStream.fail()) {
        return utils::time_point_t();
    }
#if defined(_WIN32) || defined(_WIN64)
    time_t sTime = _mkgmtime(&sTM);
#else
    time_t sTime = timegm(&sTM);
#endif
    return std::chrono::system_clock::from_time_t(sTime);
}

} // namespace utils

namespace boost {
namespace serialization {

template<class Archive> void serialize(Archive& aArchive,
                                       utils::time_point_t& aTimePoint,
                                       const unsigned int /* aVersion */)
{
    std::time_t sTimestamp;
    if constexpr (Archive::is_saving::value) {
        sTimestamp = std::chrono::system_clock::to_time_t(aTimePoint);
        aArchive & sTimestamp;
    } else {
        aArchive & sTimestamp;
        aTimePoint = std::chrono::system_clock::from_time_t(sTimestamp);
    }
}

} //  namespace serialization
} //  namespace boost
