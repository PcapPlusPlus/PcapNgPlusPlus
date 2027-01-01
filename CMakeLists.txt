cmake_minimum_required(VERSION 3.14)

project(
  PcapNgPlusPlus
  VERSION 0.1.0
  DESCRIPTION "C++14 pcapng reader and writer, a drop-in replacement for LightPcapNg"
  LANGUAGES C CXX
)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Default to Release like PcapPlusPlus does. Legacy behavior depends on it: in Debug, legacy's assert() calls abort on
# some malformed inputs that a Release build reads through, and goldens must reflect the build PcapPlusPlus ships.
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE "Release" CACHE STRING "Choose the type of build." FORCE)
  set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS "Debug" "Release" "RelWithDebInfo" "MinSizeRel")
endif()

# Same as PcapPlusPlus's PCAPPP_BUILD_COVERAGE: instruments everything for gcov, so gcovr can report on legacy/
option(PCAPNGPP_BUILD_COVERAGE "Build with gcov coverage instrumentation" OFF)
if(PCAPNGPP_BUILD_COVERAGE)
  add_compile_options(--coverage)
  add_link_options(--coverage)
endif()

# AddressSanitizer and UndefinedBehaviorSanitizer for everything, legacy included. UBSan aborts on its first report
# (no recovery), so a report fails the case instead of only printing a warning.
#
# The nonnull-attribute check is off: legacy's writer calls memcpy(dst, NULL, 0) for blocks and options without
# options to copy (light_internal.c, light_pcapng.c). That's undefined behavior, but it copies nothing, so it can't
# change a dump, and with glibc's __nonnull declarations it would fail every write and append case. Every other check
# stays on; the new backend's sanitizer gate will keep this one on too.
option(PCAPNGPP_BUILD_SANITIZERS "Build with AddressSanitizer and UndefinedBehaviorSanitizer (GCC or Clang)" OFF)
if(PCAPNGPP_BUILD_SANITIZERS)
  set(_PCAPNGPP_SANITIZER_FLAGS -fsanitize=address,undefined -fno-sanitize=nonnull-attribute
                                -fno-sanitize-recover=undefined -fno-omit-frame-pointer)
  add_compile_options(${_PCAPNGPP_SANITIZER_FLAGS})
  add_link_options(${_PCAPNGPP_SANITIZER_FLAGS})
endif()

# The legacy LightPcapNg reference implementation, built with PcapPlusPlus's own CMakeLists.txt so that the flags and
# sources match what PcapPlusPlus ships. It defines the OBJECT library `light_pcapng` and the LIGHT_PCAPNG_ZSTD option.
add_subdirectory(legacy)
add_library(light_pcapng_legacy ALIAS light_pcapng)
if(MSVC)
  # Number conversions, and functions MSVC calls unsafe. legacy/ is read-only, so its warnings can't be fixed, and they
  # would hide ours. This doesn't change the compiled code
  target_compile_options(light_pcapng PRIVATE /wd4244 /wd4267 /wd4996)
endif()

# Off by default, so that a new compiler's extra warnings don't break the build for users. CI turns it on
option(PCAPNGPP_WARNINGS_AS_ERRORS "Treat warnings in the new library and its unit tests as errors" OFF)

add_subdirectory(src)

option(PCAPNGPP_BUILD_TESTS "Build the unit tests" ON)
if(PCAPNGPP_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

option(PCAPNGPP_BUILD_BENCHMARKS "Build the benchmarks (downloads Google Benchmark)" OFF)
if(PCAPNGPP_BUILD_BENCHMARKS)
  add_subdirectory(bench)
endif()

option(PCAPNGPP_BUILD_CONFORMANCE "Build the conformance tool" ON)
if(PCAPNGPP_BUILD_CONFORMANCE)
  add_subdirectory(conformance/third_party)
  add_subdirectory(conformance/tool)
endif()
