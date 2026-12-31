/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "tectrosigner/version.h"

#include <openssl/crypto.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "TectroSigner needs OpenSSL 3.5 or later (ML-KEM and ML-DSA)."
#endif

namespace tectrosigner {

const char *version() {
    return TECTROSIGNER_VERSION_STRING;
}

std::string openssl_build_version() {
    return OPENSSL_VERSION_TEXT;
}

std::string openssl_runtime_version() {
    return OpenSSL_version(OPENSSL_VERSION);
}

bool openssl_runtime_ok() {
    return OpenSSL_version_num() >= 0x30500000UL;
}

}  // namespace tectrosigner
