# The new implementation. STATIC by default, SHARED with BUILD_SHARED_LIBS
add_library(pcapngpp BlockReader.cpp FileSource.cpp)
target_include_directories(pcapngpp PUBLIC ${PROJECT_SOURCE_DIR}/include)

if(MSVC)
  target_compile_options(pcapngpp PRIVATE /W4 $<$<BOOL:${PCAPNGPP_WARNINGS_AS_ERRORS}>:/WX>)
else()
  target_compile_options(pcapngpp PRIVATE -Wall -Wextra -Wpedantic $<$<BOOL:${PCAPNGPP_WARNINGS_AS_ERRORS}>:-Werror>)
endif()
