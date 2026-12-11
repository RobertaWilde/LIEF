cmake_minimum_required(VERSION 3.16)
project(relocation_mapping_checker LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

add_library(rmc_relocation_mapping STATIC
  src/relocation_mapping_checker.cpp
  src/relocation_mapping_check_c.cpp
)

target_include_directories(rmc_relocation_mapping PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

target_compile_options(rmc_relocation_mapping PRIVATE
  -Wall
  -Wextra
  -Wpedantic
  -Wshadow
  -Wconversion
)

find_package(Threads REQUIRED)
target_link_libraries(rmc_relocation_mapping PUBLIC Threads::Threads)

add_executable(rmc_check src/rmc_cli.cpp)
target_link_libraries(rmc_check PRIVATE rmc_relocation_mapping)
target_compile_options(rmc_check PRIVATE -Wall -Wextra -Wpedantic)

add_executable(rmc_tests tests/test_relocation_mapping_checker.cpp)
target_link_libraries(rmc_tests PRIVATE rmc_relocation_mapping Threads::Threads)
target_compile_options(rmc_tests PRIVATE -Wall -Wextra -Wpedantic)

add_executable(rmc_c_api_test tests/test_c_api.c)
target_link_libraries(rmc_c_api_test PRIVATE rmc_relocation_mapping Threads::Threads)
target_compile_options(rmc_c_api_test PRIVATE -Wall -Wextra -Wpedantic)
set_target_properties(rmc_c_api_test PROPERTIES LINKER_LANGUAGE CXX)

enable_testing()
add_test(NAME relocation_mapping_checker
  COMMAND rmc_tests
)
add_test(NAME relocation_mapping_checker_c_api
  COMMAND rmc_c_api_test /bin/cat
)
