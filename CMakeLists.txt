cmake_minimum_required(VERSION 3.24)

include(cmake/utils.cmake)

if (NOT DEFINED VCPKG_ROOT AND DEFINED "ENV{VCPKG_ROOT}")
  set(VCPKG_ROOT "$ENV{VCPKG_ROOT}")
endif()

if (NOT DEFINED VCPKG_ROOT)
  message(FATAL_ERROR "Variable VCPKG_ROOT is not set")
endif()

#
# VCPKG_TARGET_TRIPLET, VCPKG_HOST_TRIPLET, $ENV{VCPKG_TARGET_TRIPLET},
# $ENV{VCPKG_HOST_TRIPLET} values:
# Linux:      x64-linux
# MacOS:      x64-osx 
# MS Windows: x64-windows / x64-windows-static
# etc.
#
# Note: by default "x64-windows-static" is considered as default
#       HOST and TARGET platforms (but it may be changed in the future)
if (WIN32)
  if (NOT DEFINED CMAKE_GENERATOR_PLATFORM)
    set(CMAKE_GENERATOR_PLATFORM "x64")
    message("DEFINE PLATFORM: ${CMAKE_GENERATOR_PLATFORM}")
  endif()

  if(CMAKE_GENERATOR_PLATFORM STREQUAL "Win32")
    set(BUILD_x86 TRUE)
    message("-----> BUILD FOR x86 WIN32")
    set(VCPKG_TARGET_TRIPLET "x86-windows-static-md")
	set(VCPKG_HOST_TRIPLET "x86-windows-static-md")
  else()
    message("-----> BUILD FOR x64 WIN32")
    set(VCPKG_TARGET_TRIPLET "x64-windows-static-md")
	set(VCPKG_HOST_TRIPLET "x64-windows-static-md")
  endif()
endif()

message(STATUS "VCPKG_HOST_TRIPLET: ${VCPKG_HOST_TRIPLET}")
message(STATUS "VCPKG_TARGET_TRIPLET: ${VCPKG_TARGET_TRIPLET}")

# Set CMake to use vcpkg toolchain
make_var_path("${VCPKG_ROOT}" "scripts/buildsystems/vcpkg.cmake" CMAKE_TOOLCHAIN_FILE)
message(STATUS "CMAKE_TOOLCHAIN_FILE: ${CMAKE_TOOLCHAIN_FILE}")

cmake_policy(SET CMP0167 NEW)
project("rocksdb-ep" VERSION 1.0.0)

#
# API documentation is optional and disabled by default; enable it with
# `-DROCKSDB_EP_BUILD_DOCS=ON` and build the `docs` target (requires Doxygen)
#
option(ROCKSDB_EP_BUILD_DOCS "Build API documentation with Doxygen" OFF)

#
# Compiler warnings for the project's own targets (third-party headers are
# included as system headers by the imported vcpkg targets)
#
if (MSVC)
  add_compile_options(/W4)
else()
  add_compile_options(-Wall -Wextra)
endif()

set(A_MASK "*.a")
set(LIB_MASK "*.lib")
set(C_MASK "*.c")
set(H_MASK "*.h")
set(HPP_MASK "*.hpp")
set(CPP_MASK "*.cpp")
set(GO_MASK "*.go")
set(CC_MASK "*.cc")
set(ALL_MASK "*")
set(PROTO_MASK "*.proto")
set(ENDLINE "\n")

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

if (WIN32)
  # if (BUILD_x86)
  #   set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/../bin/$<CONFIG>/x86")
  # endif()
  #
  # if (NOT DEFINED VCINSTALLDIR)
  #   set(VCINSTALLDIR $ENV{VCINSTALLDIR})
  # else()
  #   message(FATAL_ERROR "VCINSTALLDIR should come from environment, you should run cmake from VS Command Prompt")
  # endif()
  #
  # if (NOT DEFINED VCINSTALLDIR)
  #   set(VCINSTALLDIR $CACHE{VCINSTALLDIR0})
  # endif()
  #
  # if (NOT DEFINED VCINSTALLDIR)
  #   message(FATAL_ERROR "VCINSTALLDIR is not defined, did you run cmake from VS Command Prompt?")
  # endif()
  #
  # normalize_env_path("${VCINSTALLDIR}" VCINSTALLDIR)
  #
  # set(VCINSTALLDIR0 ${VCINSTALLDIR} CACHE STRING "x" FORCE)
  add_compile_definitions(NOMINMAX)
  add_compile_definitions(_SILENCE_ALL_CXX17_DEPRECATION_WARNINGS)
endif()
  
# message(STATUS "CMAKE_RUNTIME_OUTPUT_DIRECTORY: ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}")
# set(CMAKE_INSTALL_PREFIX ${CMAKE_CURRENT_SOURCE_DIR}/install)
#
#if ("${VCPKG_TRIPLET}" STREQUAL "x64-windows-static")
#	set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
#endif()
#
# set(VCPKG_INSTALLED_DIR ${CMAKE_BINARY_DIR}/vcpkg_installed)
# set(VCPKG_INSTALLED_TOOLS_DIR ${VCPKG_INSTALLED_DIR}/${VCPKG_HOST_TRIPLET}/tools)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

enable_testing()

# if (UNIX)
#   # Process `openssl.cfg` configuration if it is provided by VCPKG
#   normalize_env_path("${CMAKE_CURRENT_BINARY_DIR}/vcpkg_installed/${VCPKG_TARGET_TRIPLET}/etc/ssl" OPENSSL_CONFIG_DIR_SRC)
#   if (EXISTS "${OPENSSL_CONFIG_DIR_SRC}")
#     message(STATUS "openssl configuration provided by VCPKG: \"${OPENSSL_CONFIG_DIR_SRC}\"")
#   else()
#     message(WARNING "openssl configuration provided by VCPKG ${OPENSSL_CONFIG_DIR_SRC} is absent")
#     set(OPENSSL_CONFIG_DIR_SRC "")
#   endif()
# endif()

find_package(RocksDB CONFIG REQUIRED)
find_package(spdlog CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(Boost CONFIG REQUIRED COMPONENTS serialization unit_test_framework program_options asio)
# find_package(reflectcpp CONFIG REQUIRED)
# find_package(ZeroMQ CONFIG REQUIRED)
# find_package(crashpad CONFIG REQUIRED)

add_subdirectory(src)
add_subdirectory(tests)
add_subdirectory(apps)

#
# API documentation (Doxygen). The target is not a part of ALL and is built
# only on demand: `cmake --build <build-dir> --target docs`
#
if (ROCKSDB_EP_BUILD_DOCS)
  find_package(Doxygen 1.9.8 REQUIRED OPTIONAL_COMPONENTS dot)

  set(DOXYGEN_INPUT_DIR "${PROJECT_SOURCE_DIR}")
  set(DOXYGEN_OUTPUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/docs")

  if (DOXYGEN_DOT_FOUND)
    set(DOXYGEN_HAVE_DOT "YES")
  else()
    set(DOXYGEN_HAVE_DOT "NO")
  endif()

  configure_file("${PROJECT_SOURCE_DIR}/docs/Doxyfile.in"
                 "${CMAKE_CURRENT_BINARY_DIR}/Doxyfile"
                 @ONLY)

  add_custom_target(docs
      COMMAND "${DOXYGEN_EXECUTABLE}" "${CMAKE_CURRENT_BINARY_DIR}/Doxyfile"
      WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
      COMMENT "Generating API documentation with Doxygen"
      VERBATIM)
endif()

# message(STATUS "CMAKE_INSTALL_PREFIX: ${CMAKE_INSTALL_PREFIX}")
