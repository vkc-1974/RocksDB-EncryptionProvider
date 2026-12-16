#pragma once
#include <chrono>
#include <cstddef>
#include <ctime>
#include <format>
#include <iomanip>
#include <ios>
#include <sstream>
#include <stdexcept>
#include <string>
#include <boost/serialization/serialization.hpp>
#include <boost/serialization/string.hpp>
#include <boost/serialization/vector.hpp>
#include "BaseTypes.h"

/**
 * @file BaseUtils.h
 * @brief Stream/date helpers and Boost.Serialization support for
 *        `utils::time_point_t`.
 */

/**
 * @brief Generic utility helpers used across the project.
 */
namespace utils
{
/**
 * @brief Pads a stream with zero bytes up to the requested alignment.
 *
 * The current stream size is padded with `'\0'` bytes so that the resulting
 * size becomes a multiple of @p aAlignment.
 *
 * @param[in,out] aStream    Stream to pad.
 * @param[in]     aAlignment Alignment in bytes; must be greater than 0.
 *
 * @note The padding is computed as `(aAlignment - size % aAlignment) % aAlignment`,
 *       so an already aligned stream is left unchanged.
 */
inline void alignStream(std::stringstream& aStream,
                        const std::size_t aAlignment)
{
    if (aAlignment == 0) {
        throw std::invalid_argument(
            std::format("[{0:s}] Alignment must be greater than 0", __FUNCTION__));
    }

    const std::streampos sPosition = aStream.tellp();
    if (sPosition < std::streampos(0)) {
        throw std::runtime_error(
            std::format("[{0:s}] Failed to determine the current stream position",
                        __FUNCTION__));
    }

    const std::size_t sCurrentSize = static_cast<std::size_t>(sPosition);
    const std::size_t sPadding =
        (aAlignment - (sCurrentSize % aAlignment)) % aAlignment;
    for (std::size_t sIdx = 0; sIdx < sPadding; sIdx++) {
        aStream.put('\0');
    }
}

/**
 * @brief Formats a time point as an ISO-8601 UTC string.
 *
 * @param[in] aTPoint Time point to format.
 *
 * @return String in the `YYYY-MM-DDTHH:MM:SSZ` format.
 */
inline std::string toISO8601UTC(const utils::time_point_t& aTPoint)
{
    auto sT = std::chrono::system_clock::to_time_t(aTPoint);
    std::tm sTM = *std::gmtime(&sT);
    std::ostringstream sOStream;
    sOStream << std::put_time(&sTM, "%Y-%m-%dT%H:%M:%SZ");
    return sOStream.str();
}

/**
 * @brief Parses an ISO-8601 UTC string into a time point.
 *
 * @param[in] aISOStr String in the `YYYY-MM-DDTHH:MM:SSZ` format.
 *
 * @return Parsed time point, or a default-constructed time point (epoch) if
 *         parsing failed.
 *
 * @note Trailing characters after the parsed prefix are not rejected.
 */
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

/**
 * @brief Boost.Serialization support for `std::chrono::system_clock::time_point`.
 */
namespace boost {
namespace serialization {

/**
 * @brief Serializes/deserializes a time point as a `std::time_t` timestamp.
 *
 * @tparam Archive Boost archive type.
 * @param[in,out] aArchive   Archive to read from or write to.
 * @param[in,out] aTimePoint Time point being serialized/deserialized.
 *
 * @note The third parameter is the Boost archive version; it is unused.
 */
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
