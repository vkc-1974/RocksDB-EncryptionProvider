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

namespace utils
{

namespace details
{
template<typename E>
using enable_enum_t = typename std::enable_if<std::is_enum<E>::value, typename std::underlying_type<E>::type>::type;

} // namespace details


template<typename E>
constexpr inline details::enable_enum_t<E> underlying_value(const E e) noexcept
{
    return static_cast<typename std::underlying_type<E>::type>(e);
}

template<typename E, typename T>
constexpr inline typename std::enable_if<std::is_enum<E>::value&& std::is_integral<T>::value, E>::type to_enum(const T value) noexcept
{
    return static_cast<E>(value);
}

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

using time_duration_t = std::chrono::microseconds;
using clock_t = std::chrono::system_clock;
using time_point_t = clock_t::time_point;

} // namespace utils
