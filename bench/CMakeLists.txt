include(FetchContent)

# Google Benchmark v1.9.1, pinned by commit
set(BENCHMARK_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(BENCHMARK_ENABLE_GTEST_TESTS OFF CACHE BOOL "" FORCE)
set(BENCHMARK_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
set(BENCHMARK_ENABLE_WERROR OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
  googlebenchmark
  GIT_REPOSITORY https://github.com/google/benchmark.git
  GIT_TAG 96afad55c79e02f5dfca1374e772c2be72ba631b # v1.9.1
)
FetchContent_MakeAvailable(googlebenchmark)

add_executable(
  pcapng-bench
  BenchBackend.cpp
  Inputs.cpp
  LegacyBenchBackend.cpp
  PeakMemory.cpp
  main.cpp
)
target_link_libraries(pcapng-bench PRIVATE light_pcapng_legacy benchmark::benchmark)
if(WIN32)
  target_link_libraries(pcapng-bench PRIVATE psapi)
endif()
if(LIGHT_PCAPNG_ZSTD)
  target_compile_definitions(pcapng-bench PRIVATE PCAPNGPP_HAS_ZSTD)
endif()
if(MSVC)
  target_compile_options(pcapng-bench PRIVATE /W4)
else()
  target_compile_options(pcapng-bench PRIVATE -Wall -Wextra -Wpedantic)
endif()
