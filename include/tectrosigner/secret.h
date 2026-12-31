/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <utility>

#include "tectrosigner/bytes.h"

namespace tectrosigner {

/**
 * Bytes that are wiped when the object is destroyed, for keys and PINs. A Secret cannot be copied, only moved.
 *
 * Thread safety: not safe to modify from several threads. Reading from several threads is safe.
 */
class Secret {
public:
    Secret() = default;

    /** A secret of n zero bytes, to be filled through data(). */
    explicit Secret(size_t n) : b_(n) {}

    /** A secret that holds a copy of the bytes. */
    explicit Secret(ByteView v) : b_(v.data(), v.data() + v.size()) {}

    ~Secret();
    Secret(const Secret &) = delete;
    Secret &operator=(const Secret &) = delete;

    Secret(Secret &&o) noexcept : b_(std::move(o.b_)) { o.b_.clear(); }

    Secret &operator=(Secret &&o) noexcept;

    /** Wipes the bytes and makes the buffer empty. */
    void wipe();

    /** The bytes, for writing and reading. */
    uint8_t *data() { return b_.data(); }

    const uint8_t *data() const { return b_.data(); }

    /** The number of bytes. */
    size_t size() const { return b_.size(); }

    /** A view of the bytes. The view is valid until the Secret changes or is destroyed. */
    operator ByteView() const { return ByteView(b_.data(), b_.size()); }

private:
    Bytes b_;
};

}  // namespace tectrosigner
