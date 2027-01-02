add_library(catch2 STATIC third_party/catch2/catch_amalgamated.cpp)
# SYSTEM so the tests' warning flags don't apply to vendored code
target_include_directories(catch2 SYSTEM PUBLIC third_party/catch2)
if(ANDROID)
  # Catch2 also writes to Android's system log
  target_link_libraries(catch2 PUBLIC log)
endif()

add_executable(pcapngpp-unit-tests unit/BlockReaderTests.cpp unit/FileSourceTests.cpp)
target_link_libraries(pcapngpp-unit-tests PRIVATE pcapngpp catch2)
# The unit tests cover internal classes, whose headers are in src/
target_include_directories(pcapngpp-unit-tests PRIVATE ${PROJECT_SOURCE_DIR}/src)

if(MSVC)
  target_compile_options(pcapngpp-unit-tests PRIVATE /W4 $<$<BOOL:${PCAPNGPP_WARNINGS_AS_ERRORS}>:/WX>)
else()
  target_compile_options(pcapngpp-unit-tests PRIVATE -Wall -Wextra -Wpedantic $<$<BOOL:${PCAPNGPP_WARNINGS_AS_ERRORS}>:-Werror>)
endif()

add_test(NAME pcapngpp-unit-tests COMMAND pcapngpp-unit-tests)
