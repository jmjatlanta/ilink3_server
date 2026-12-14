cmake_minimum_required(VERSION 3.16)
project(ilink3_server LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

find_package(Threads REQUIRED)

add_library(ilink3 STATIC
  src/sbe.cpp
  src/schema.cpp
  src/crypto.cpp
  src/config.cpp
  src/compliance_log.cpp
  src/messages.cpp
  src/exec_reports.cpp
  src/connection.cpp
  src/server.cpp
  src/test_client.cpp
)
target_include_directories(ilink3 PUBLIC src)
target_compile_options(ilink3 PRIVATE
  $<$<CXX_COMPILER_ID:GNU,Clang,AppleClang>:-Wall -Wextra -Wpedantic>)
target_link_libraries(ilink3 PUBLIC Threads::Threads)

add_executable(ilink3_server src/main.cpp)
target_link_libraries(ilink3_server PRIVATE ilink3)

add_executable(ilink3_example_client src/example_client.cpp)
target_link_libraries(ilink3_example_client PRIVATE ilink3)

include(CTest)
if(BUILD_TESTING)
  add_executable(ilink3_tests tests/test_main.cpp tests/unit_tests.cpp tests/integration_tests.cpp)
  target_link_libraries(ilink3_tests PRIVATE ilink3)
  add_test(NAME ilink3_tests COMMAND ilink3_tests)
endif()
