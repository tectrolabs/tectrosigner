/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace tectrosigner {

/** A buffer of bytes. */
using Bytes = std::vector<uint8_t>;

/**
 * A read-only view of bytes that belong to someone else (C++17 has no std::span). The viewed memory must outlive the
 * view. A ByteView converts from Bytes and std::array without copying.
 *
 * Thread safety: a plain value, safe to copy and to read from several threads.
 */
class ByteView {
public:
    ByteView() = default;

    ByteView(const uint8_t *d, size_t n) : data_(d), size_(n) {}

    ByteView(const Bytes &v) : data_(v.data()), size_(v.size()) {}

    template <size_t N>
    ByteView(const std::array<uint8_t, N> &a) : data_(a.data()), size_(N) {}

    /** The first byte, or null for an empty view. */
    const uint8_t *data() const { return data_; }

    /** The number of bytes. */
    size_t size() const { return size_; }

    /** The bytes of a C string, without the terminating zero. The string must outlive the view. */
    static ByteView text(const char *s) { return ByteView(reinterpret_cast<const uint8_t *>(s), std::strlen(s)); }

private:
    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
};

}  // namespace tectrosigner
