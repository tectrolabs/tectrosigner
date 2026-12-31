# Copyright 2026 TectroLabs L.L.C.
#
# Licensed under the Apache License, Version 2.0 (the "License").
# You may obtain a copy of the License in the file LICENSE or at
# http://www.apache.org/licenses/LICENSE-2.0

# The PKCS#11 module. The code is compiled once as objects. The static library tectrosigner_pkcs11_core is what the tests
# link (they put a fake device provider in place of the system). The shared library tectrosigner_pkcs11 is the module.

set(PKCS11_SOURCES
  src/entry.cpp
  src/module.cpp
  src/objects.cpp
  src/config.cpp
  src/provider.cpp
  src/log.cpp)

add_library(tectrosigner_pkcs11_objects OBJECT ${PKCS11_SOURCES})
target_include_directories(tectrosigner_pkcs11_objects PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${PROJECT_SOURCE_DIR}/third_party)
target_link_libraries(tectrosigner_pkcs11_objects PUBLIC tectrosigner::tectrosigner)
target_compile_definitions(tectrosigner_pkcs11_objects PUBLIC CRYPTOKI_EXPORTS=1)
if(MSVC)
  target_compile_options(tectrosigner_pkcs11_objects PRIVATE /W4)
else()
  target_compile_options(tectrosigner_pkcs11_objects PRIVATE -Wall -Wextra)
endif()
if(NOT WIN32)
  # Only the three functions that are marked for export stay visible.
  target_compile_options(tectrosigner_pkcs11_objects PRIVATE -fvisibility=hidden -fvisibility-inlines-hidden)
endif()

add_library(tectrosigner_pkcs11_core STATIC $<TARGET_OBJECTS:tectrosigner_pkcs11_objects>)
target_link_libraries(tectrosigner_pkcs11_core PUBLIC tectrosigner_pkcs11_objects)

add_library(tectrosigner_pkcs11 SHARED $<TARGET_OBJECTS:tectrosigner_pkcs11_objects>)
target_link_libraries(tectrosigner_pkcs11 PRIVATE tectrosigner_pkcs11_objects)
# The file name of the module. This is the only place that names it (the release scripts have one variable for it).
set(TECTROSIGNER_PKCS11_OUTPUT_NAME tectrosigner-pkcs11)
set_target_properties(tectrosigner_pkcs11 PROPERTIES OUTPUT_NAME ${TECTROSIGNER_PKCS11_OUTPUT_NAME})
if(WIN32)
  set_target_properties(tectrosigner_pkcs11 PROPERTIES PREFIX "")
  if(NOT MSVC)
    # no DLL of the compiler runtime (libgcc, libstdc++, winpthread) is needed next to the module
    target_link_options(tectrosigner_pkcs11 PRIVATE -static)
  endif()
elseif(APPLE)
  target_link_options(tectrosigner_pkcs11 PRIVATE "LINKER:-exported_symbols_list,${CMAKE_CURRENT_SOURCE_DIR}/exports/exports.exp")
else()
  target_link_options(tectrosigner_pkcs11 PRIVATE
    "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exports/exports.map"
    "LINKER:--exclude-libs,ALL")
endif()

# The module goes to lib/ of the prefix on every system (the DLL of Windows too, it is a runtime file there).
install(TARGETS tectrosigner_pkcs11 LIBRARY DESTINATION lib RUNTIME DESTINATION lib)

if(TECTROSIGNER_BUILD_TESTS)
  add_executable(pkcs11_header_test tests/header_values_test.cpp)
  target_include_directories(pkcs11_header_test PRIVATE ${PROJECT_SOURCE_DIR}/third_party)
  add_test(NAME pkcs11_header COMMAND pkcs11_header_test)

  add_executable(pkcs11_config_test tests/config_test.cpp)
  target_include_directories(pkcs11_config_test PRIVATE ${PROJECT_SOURCE_DIR}/tests)
  target_link_libraries(pkcs11_config_test PRIVATE tectrosigner_pkcs11_core)
  add_test(NAME pkcs11_config COMMAND pkcs11_config_test)

  add_executable(pkcs11_test tests/pkcs11_test.cpp)
  target_include_directories(pkcs11_test PRIVATE ${PROJECT_SOURCE_DIR}/tests)
  target_link_libraries(pkcs11_test PRIVATE tectrosigner_pkcs11_core)
  add_test(NAME pkcs11 COMMAND pkcs11_test)

  add_executable(pkcs11_objects_test tests/objects_test.cpp)
  target_include_directories(pkcs11_objects_test PRIVATE ${PROJECT_SOURCE_DIR}/tests)
  target_link_libraries(pkcs11_objects_test PRIVATE tectrosigner_pkcs11_core)
  add_test(NAME pkcs11_objects COMMAND pkcs11_objects_test)

  add_executable(pkcs11_log_test tests/log_test.cpp)
  target_include_directories(pkcs11_log_test PRIVATE ${PROJECT_SOURCE_DIR}/tests)
  target_link_libraries(pkcs11_log_test PRIVATE tectrosigner_pkcs11_core)
  add_test(NAME pkcs11_log COMMAND pkcs11_log_test)

  # A test with a real device (see the top of the file). It is built but it is not a ctest test.
  add_executable(pkcs11_live_test tests/live_test.cpp)
  target_include_directories(pkcs11_live_test PRIVATE ${PROJECT_SOURCE_DIR}/third_party)
  target_link_libraries(pkcs11_live_test PRIVATE tectrosigner::tectrosigner ${CMAKE_DL_LIBS})

  # The same checks against any PKCS#11 module (a reference implementation, this module). Not a ctest test.
  add_executable(pkcs11_conformance_test tests/conformance_test.cpp)
  target_include_directories(pkcs11_conformance_test PRIVATE ${PROJECT_SOURCE_DIR}/third_party)
  target_link_libraries(pkcs11_conformance_test PRIVATE tectrosigner::tectrosigner ${CMAKE_DL_LIBS})

  add_executable(pkcs11_load_test tests/load_test.cpp)
  target_include_directories(pkcs11_load_test PRIVATE ${PROJECT_SOURCE_DIR}/third_party ${PROJECT_SOURCE_DIR}/tests
    ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_definitions(pkcs11_load_test PRIVATE TS_PKCS11_MODULE="$<TARGET_FILE:tectrosigner_pkcs11>")
  target_link_libraries(pkcs11_load_test PRIVATE ${CMAKE_DL_LIBS})
  if(TECTROSIGNER_STATIC_OPENSSL)
    target_compile_definitions(pkcs11_load_test PRIVATE TS_PKCS11_STATIC_OPENSSL=1)
  endif()
  add_dependencies(pkcs11_load_test tectrosigner_pkcs11)
  add_test(NAME pkcs11_load COMMAND pkcs11_load_test)
endif()
