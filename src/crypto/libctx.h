/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <openssl/types.h>

namespace tectrosigner {
namespace crypto {

/* The private OpenSSL library context of the library: only the default provider, and no configuration file is read. The
 * providers and settings of a program that loads the PKCS#11 module therefore do not apply. Made on first use and kept
 * until the program ends. */
OSSL_LIB_CTX *library_context();

}  // namespace crypto
}  // namespace tectrosigner
