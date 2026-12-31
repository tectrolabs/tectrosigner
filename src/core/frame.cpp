/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "core/frame.h"

#include <cstring>
#include <stdexcept>

#include "crypto/crypto.h"

namespace tectrosigner {

FrameCodec::FrameCodec(ByteView key) : key_(key) {
    if (key.size() != crypto::kAes256KeyBytes) {
        throw std::invalid_argument("a frame key must be 32 bytes");
    }
}

std::array<uint8_t, 12> FrameCodec::nonce(uint64_t counter) {
    std::array<uint8_t, 12> n{};
    for (int i = 0; i < 8; i++) {
        n[4 + i] = static_cast<uint8_t>(counter >> (8 * i));
    }
    return n;
}

Bytes FrameCodec::seal(uint64_t counter, ByteView plaintext) const {
    if (plaintext.size() > kMaxFramePlaintext) {
        throw std::invalid_argument("frame plaintext is too long");
    }
    const uint8_t hdr[kFrameHeaderBytes] = {kTypeFrame, static_cast<uint8_t>(plaintext.size()),
                                            static_cast<uint8_t>(plaintext.size() >> 8)};
    const auto n = nonce(counter);
    Bytes body = crypto::aes256gcm_seal(key_, n, ByteView(hdr, sizeof hdr), plaintext);
    Bytes out(sizeof hdr + body.size());
    std::memcpy(out.data(), hdr, sizeof hdr);
    std::memcpy(out.data() + sizeof hdr, body.data(), body.size());
    return out;
}

bool FrameCodec::open(uint64_t counter, ByteView frame, Bytes &plaintext) const {
    plaintext.clear();
    if (frame.size() < kFrameHeaderBytes + kFrameTagBytes || frame.data()[0] != kTypeFrame) {
        return false;
    }
    const size_t len = static_cast<size_t>(frame.data()[1]) | (static_cast<size_t>(frame.data()[2]) << 8);
    if (len < 1 || len > kMaxFramePlaintext || frame.size() != kFrameHeaderBytes + len + kFrameTagBytes) {
        return false;
    }
    const auto n = nonce(counter);
    return crypto::aes256gcm_open(key_, n, ByteView(frame.data(), kFrameHeaderBytes),
                                  ByteView(frame.data() + kFrameHeaderBytes, len + kFrameTagBytes), plaintext);
}

}  // namespace tectrosigner
