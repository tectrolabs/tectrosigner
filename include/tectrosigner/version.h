/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <string>

namespace tectrosigner {

/** The version of this library, for example "0.1.0". */
const char *version();

/** The version of the OpenSSL that the library was built with. */
std::string openssl_build_version();

/** The version of the OpenSSL that runs now. */
std::string openssl_runtime_version();

/** True when the OpenSSL that runs is 3.5 or later. */
bool openssl_runtime_ok();

}  // namespace tectrosigner
