/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "tectrosigner/product.h"

namespace tectrosigner {

namespace {

/* The major version of the firmware and the product that it stands for. Keep it as the firmware has it. */
struct Product {
    uint8_t firmware_major;
    const char *name;
};

const Product kProducts[] = {
        {1, "TectroSigner PQ"},
};

}  // namespace

const char *product_name(uint8_t firmware_major) {
    for (const Product &p : kProducts) {
        if (p.firmware_major == firmware_major) {
            return p.name;
        }
    }
    return nullptr;
}

}  // namespace tectrosigner
