/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include <cstdio>
#include <cstring>

#include "tectrosigner/version.h"

int main() {
    int fail = 0;
    if (std::strlen(tectrosigner::version()) == 0) {
        std::fprintf(stderr, "FAIL empty library version\n");
        fail = 1;
    }
    if (!tectrosigner::openssl_runtime_ok()) {
        std::fprintf(stderr, "FAIL the OpenSSL at run time is older than 3.5: %s\n",
                     tectrosigner::openssl_runtime_version().c_str());
        fail = 1;
    }
    std::printf("%s\n", fail ? "FAIL" : "PASS version");
    return fail;
}
