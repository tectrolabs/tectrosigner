# Copyright 2026 TectroLabs L.L.C.
#
# Licensed under the Apache License, Version 2.0 (the "License").
# You may obtain a copy of the License in the file LICENSE or at
# http://www.apache.org/licenses/LICENSE-2.0

cmake_minimum_required(VERSION 3.16)
project(tectrosigner VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(TECTROSIGNER_STATIC_OPENSSL "Link OpenSSL statically" OFF)
option(TECTROSIGNER_BUILD_TOOLS "Build tsigner" ON)
option(TECTROSIGNER_BUILD_TESTS "Build the tests" ON)
option(TECTROSIGNER_BUILD_PKCS11 "Build the PKCS#11 module" ON)
option(TECTROSIGNER_STATIC_PROGRAMS "Link tsigner as a fully static program (not the test programs, which load the module with dlopen)" OFF)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(RequireOpenSSL35)
include(Hardening)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(TECTROSIGNER_SOURCES
  src/core/version.cpp
  src/crypto/crypto.cpp
  src/discovery/discovery.cpp
  src/discovery/instance_id.cpp
  src/core/status.cpp
  src/core/public_key_file.cpp
  src/core/frame.cpp
  src/core/session.cpp
  src/core/device.cpp
  src/core/product.cpp
  src/core/secret.cpp
  src/core/verify.cpp
)
if(NOT WIN32)
  list(APPEND TECTROSIGNER_SOURCES src/transport/serial_posix.cpp src/discovery/discovery_sysfs.cpp)
endif()
list(APPEND TECTROSIGNER_SOURCES src/discovery/discovery_freebsd.cpp)
if(APPLE)
  list(APPEND TECTROSIGNER_SOURCES src/discovery/macos_iokit.cpp)
endif()
if(WIN32)
  list(APPEND TECTROSIGNER_SOURCES src/transport/serial_win32.cpp src/discovery/windows_setupapi.cpp)
endif()

add_library(tectrosigner ${TECTROSIGNER_SOURCES})
add_library(tectrosigner::tectrosigner ALIAS tectrosigner)
target_include_directories(tectrosigner PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src> # for the tools and tests of this tree, never installed
  $<INSTALL_INTERFACE:include>)
target_link_libraries(tectrosigner PUBLIC OpenSSL::Crypto)
if(APPLE)
  target_link_libraries(tectrosigner PUBLIC "-framework IOKit" "-framework CoreFoundation")
endif()
if(WIN32)
  # bcrypt: a static libcrypto of OpenSSL 4 (for example the MSYS2 package) gets its random bytes from BCryptGenRandom. The
  # library is a system DLL of every Windows 11, and a link of OpenSSL 3.5 does not use it.
  target_link_libraries(tectrosigner PUBLIC setupapi cfgmgr32 advapi32 bcrypt)
endif()
if(NOT WIN32)
  find_package(Threads REQUIRED)
  target_link_libraries(tectrosigner PUBLIC Threads::Threads)
endif()
target_include_directories(tectrosigner PRIVATE src)
target_compile_definitions(tectrosigner PRIVATE TECTROSIGNER_VERSION_STRING="${PROJECT_VERSION}")
if(MSVC)
  target_compile_options(tectrosigner PRIVATE /W4)
else()
  target_compile_options(tectrosigner PRIVATE -Wall -Wextra)
endif()

# The library, its headers and tsigner. The headers of src/ (the parts that tests use) are not installed.
install(TARGETS tectrosigner ARCHIVE DESTINATION lib LIBRARY DESTINATION lib)
install(DIRECTORY include/tectrosigner DESTINATION include FILES_MATCHING PATTERN "*.h")

if(TECTROSIGNER_BUILD_TOOLS)
  add_library(tsigner_lib STATIC
    tools/tsigner/console.cpp
    tools/tsigner/options.cpp
    tools/tsigner/terminal.cpp
    tools/tsigner/usage.cpp
    tools/tsigner/commands.cpp
    tools/tsigner/commands_support.cpp
    tools/tsigner/commands_info.cpp
    tools/tsigner/commands_keys.cpp
    tools/tsigner/commands_secrets.cpp)
  target_include_directories(tsigner_lib PUBLIC tools/tsigner)
  target_link_libraries(tsigner_lib PUBLIC tectrosigner::tectrosigner)
  add_executable(tsigner tools/tsigner/main.cpp)
  install(TARGETS tsigner RUNTIME DESTINATION bin)
  target_link_libraries(tsigner PRIVATE tsigner_lib)
  if(TECTROSIGNER_STATIC_PROGRAMS)
    # a static program has no ASLR and no RELRO, so it is not made position independent
    set_target_properties(tsigner PROPERTIES POSITION_INDEPENDENT_CODE OFF)
    target_link_options(tsigner PRIVATE -static)
  endif()
  # The example of docs/library.md is built with the tools so that it cannot go out of date.
  add_executable(sign_file docs/examples/sign_file.cpp)
  target_link_libraries(sign_file PRIVATE tectrosigner::tectrosigner)
endif()

if(TECTROSIGNER_BUILD_TESTS)
  enable_testing()
  add_executable(version_test tests/version_test.cpp)
  target_link_libraries(version_test PRIVATE tectrosigner::tectrosigner)
  add_test(NAME version COMMAND version_test)
  add_executable(crypto_test tests/crypto_test.cpp)
  target_link_libraries(crypto_test PRIVATE tectrosigner::tectrosigner)
  add_test(NAME crypto COMMAND crypto_test)
  add_executable(isolation_test tests/isolation_test.cpp)
  target_link_libraries(isolation_test PRIVATE tectrosigner::tectrosigner)
  add_test(NAME isolation COMMAND isolation_test)
  add_executable(discovery_test tests/discovery_test.cpp)
  target_link_libraries(discovery_test PRIVATE tectrosigner::tectrosigner)
  target_include_directories(discovery_test PRIVATE src) # the parts that are not installed
  add_test(NAME discovery COMMAND discovery_test)
  if(TECTROSIGNER_BUILD_TOOLS)
    add_executable(tsigner_quiet_test tests/tsigner_quiet_test.cpp)
    target_link_libraries(tsigner_quiet_test PRIVATE tsigner_lib)
    if(NOT WIN32)
      # The command line tests use pipes, file modes and /tmp, so they are not built on Windows.
      add_executable(cli_test tests/cli_test.cpp)
      target_link_libraries(cli_test PRIVATE tsigner_lib)
      add_test(NAME cli COMMAND cli_test)
      add_executable(interrupt_test tests/interrupt_test.cpp)
      target_link_libraries(interrupt_test PRIVATE tsigner_lib)
      add_test(NAME interrupt COMMAND interrupt_test $<TARGET_FILE:tsigner>)
      add_executable(options_test tests/options_test.cpp)
      target_link_libraries(options_test PRIVATE tectrosigner::tectrosigner)
      add_test(NAME options COMMAND options_test $<TARGET_FILE:tsigner> ${CMAKE_CURRENT_SOURCE_DIR}/tests/data/tsigner_usage.txt)
      add_test(NAME quiet COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_quiet.sh $<TARGET_FILE:tsigner_quiet_test> $<TARGET_FILE:tsigner>)
    endif()
  endif()
  add_executable(live_commands tests/live_commands.cpp)
  target_link_libraries(live_commands PRIVATE tectrosigner::tectrosigner)
  add_executable(live_test tests/live_test.cpp)
  target_link_libraries(live_test PRIVATE tectrosigner::tectrosigner)
  add_executable(commands_test tests/commands_test.cpp)
  target_link_libraries(commands_test PRIVATE tectrosigner::tectrosigner)
  add_test(NAME commands COMMAND commands_test)
  add_executable(session_test tests/session_test.cpp)
  target_link_libraries(session_test PRIVATE tectrosigner::tectrosigner)
  target_include_directories(session_test PRIVATE src)
  add_test(NAME session COMMAND session_test)
  add_executable(retry_test tests/retry_test.cpp)
  target_link_libraries(retry_test PRIVATE tectrosigner::tectrosigner)
  add_test(NAME retry COMMAND retry_test)
  if(NOT WIN32)
    add_executable(transport_test tests/transport_test.cpp)
    target_link_libraries(transport_test PRIVATE tectrosigner::tectrosigner)
    add_test(NAME transport COMMAND transport_test)
  endif()
endif()

if(TECTROSIGNER_BUILD_PKCS11)
  add_subdirectory(pkcs11)
endif()
