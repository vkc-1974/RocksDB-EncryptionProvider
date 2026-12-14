#pragma once
#include <utility>
#include <string>
#include <cstdlib>
#include <cstdio>
#include <cstdint>
#include <type_traits>
#include <chrono>
#include <charconv>
#include <system_error>
#include <spdlog/spdlog.h>

/**
 * @file BaseTypes.h
 * @brief Small generic helpers: enum/underlying-type casts, string-to-integer
 *        conversion and common time aliases.
 */

/**
 * @brief Generic utility helpers used across the project.
 */
namespace utils
{

/**
 * @brief Implementation details of the `utils` helpers.
 */
namespace details
{
/**
 * @brief SFINAE helper: `underlying_type_t<E>` for enum types only.
 *
 * @tparam E Enumeration type.
 */
template<typename E>
using enable_enum_t = typename std::enable_if<std::is_enum<E>::value, typename std::underlying_type<E>::type>::type;

} // namespace details


/**
 * @brief Returns the underlying integral value of an enumeration.
 *
 * @tparam E Enumeration type.
 * @param[in] e Enumerator value.
 *
 * @return Value cast to the underlying integral type.
 */
template<typename E>
constexpr inline details::enable_enum_t<E> underlying_value(const E e) noexcept
{
    return static_cast<typename std::underlying_type<E>::type>(e);
}

/**
 * @brief Converts an integral value to an enumeration value.
 *
 * @tparam E Enumeration type (must be an enum).
 * @tparam T Integral type (must be an integral).
 * @param[in] value Integral value to convert.
 *
 * @return Enumeration value with the same underlying representation.
 *
 * @note No range check is performed: the caller is responsible for passing a
 *       value that belongs to the enumeration.
 */
template<typename E, typename T>
constexpr inline typename std::enable_if<std::is_enum<E>::value&& std::is_integral<T>::value, E>::type to_enum(const T value) noexcept
{
    return static_cast<E>(value);
}

/**
 * @brief Parses an integer from a string.
 *
 * The whole string must be consumed; leading/trailing garbage makes the
 * conversion fail.
 *
 * @tparam T Integral type to parse into.
 * @param[in]  aStringValue String to parse.
 * @param[out] aDstValue    Parsed value; unchanged on failure.
 *
 * @return `true` if the whole string was parsed, `false` otherwise.
 */
template <typename T> inline bool toInteger(const std::string& aStringValue,
                                            T& aDstValue)
{
    auto [sPtr, sEc] = std::from_chars(aStringValue.data(),
                                       aStringValue.data() + aStringValue.size(),
                                       aDstValue);
    if (sEc != std::errc() ||
        sPtr != aStringValue.data() + aStringValue.size()) {
        return false;
    }

    return true;
}

/// @brief Duration type used for time intervals (microseconds).
using time_duration_t = std::chrono::microseconds;

/// @brief Clock type used for timestamps.
using clock_t = std::chrono::system_clock;

/// @brief Point in time type used for timestamps.
using time_point_t = clock_t::time_point;

} // namespace utils
