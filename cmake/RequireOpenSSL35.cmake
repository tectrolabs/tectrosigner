# Copyright 2026 TectroLabs L.L.C.
#
# Licensed under the Apache License, Version 2.0 (the "License").
# You may obtain a copy of the License in the file LICENSE or at
# http://www.apache.org/licenses/LICENSE-2.0

# OpenSSL 3.5 or later is a hard requirement (ML-KEM, ML-DSA, AES-GCM, SHA-256, SHAKE-256).
# Set TECTROSIGNER_STATIC_OPENSSL=ON to link it statically (release builds).
# Set OPENSSL_ROOT_DIR to use an OpenSSL outside the system paths.

set(TECTROSIGNER_OPENSSL_MIN "3.5.0")

if(TECTROSIGNER_STATIC_OPENSSL)
  set(OPENSSL_USE_STATIC_LIBS TRUE)
endif()

find_package(OpenSSL QUIET)

if(NOT OPENSSL_FOUND)
  message(FATAL_ERROR
    "TectroSigner needs OpenSSL ${TECTROSIGNER_OPENSSL_MIN} or later and no OpenSSL was found.\n"
    "Install OpenSSL 3.5 or later (with its headers) and point CMake at it:\n"
    "  cmake -DOPENSSL_ROOT_DIR=/path/to/openssl-3.5 ...")
endif()

if(OPENSSL_VERSION VERSION_LESS TECTROSIGNER_OPENSSL_MIN)
  message(FATAL_ERROR
    "TectroSigner needs OpenSSL ${TECTROSIGNER_OPENSSL_MIN} or later, but CMake found ${OPENSSL_VERSION} "
    "in ${OPENSSL_INCLUDE_DIR}.\n"
    "Older versions have no ML-KEM and no ML-DSA. Install OpenSSL 3.5 or later and point CMake at it:\n"
    "  cmake -DOPENSSL_ROOT_DIR=/path/to/openssl-3.5 ...\n"
    "To discard a cached older choice, delete the build folder or add -UOPENSSL_*.")
endif()

# The version variable of FindOpenSSL can come from pkg-config and not from the headers that the build uses,
# so the headers are checked by compiling a test.
include(CheckCXXSourceCompiles)
set(CMAKE_REQUIRED_INCLUDES "${OPENSSL_INCLUDE_DIR}")
check_cxx_source_compiles("
#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error too old
#endif
int main() { return 0; }
" TECTROSIGNER_OPENSSL_HEADERS_OK)
unset(CMAKE_REQUIRED_INCLUDES)
if(NOT TECTROSIGNER_OPENSSL_HEADERS_OK)
  message(FATAL_ERROR
    "TectroSigner needs OpenSSL ${TECTROSIGNER_OPENSSL_MIN} or later, but the headers in ${OPENSSL_INCLUDE_DIR} are older.\n"
    "Older versions have no ML-KEM and no ML-DSA. Install OpenSSL 3.5 or later and point CMake at it:\n"
    "  cmake -DOPENSSL_ROOT_DIR=/path/to/openssl-3.5 ...")
endif()

message(STATUS "OpenSSL ${OPENSSL_VERSION} (${OPENSSL_CRYPTO_LIBRARY})")
