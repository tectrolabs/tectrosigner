/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "tectrosigner/secret.h"

#include "crypto/crypto.h"

namespace tectrosigner {

Secret::~Secret() {
    crypto::cleanse(b_);
}

Secret &Secret::operator=(Secret &&o) noexcept {
    if (this != &o) {
        crypto::cleanse(b_);
        b_ = std::move(o.b_);
        o.b_.clear();
    }
    return *this;
}

void Secret::wipe() {
    crypto::cleanse(b_);
    b_.clear();
}

}  // namespace tectrosigner
