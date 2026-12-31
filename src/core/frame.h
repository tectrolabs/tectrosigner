/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <array>

#include "tectrosigner/bytes.h"
#include "tectrosigner/product.h"
#include "tectrosigner/secret.h"

namespace tectrosigner {

/** The type byte of the HELLO message that opens a session. */
constexpr uint8_t kTypeHello = 21;
/** The type byte of an encrypted frame. */
constexpr uint8_t kTypeFrame = 40;
/** The size of the header of a frame, in bytes. */
constexpr size_t kFrameHeaderBytes = 3;
/** The size of the authentication tag of a frame, in bytes. */
constexpr size_t kFrameTagBytes = 16;
/** The largest plaintext that one frame carries, in bytes. */
constexpr size_t kMaxFramePlaintext = 16384;

/**
 * Seals and opens the frames of one direction of a session. Each frame is encrypted and authenticated with AES-256-GCM
 * under the key of that direction and a counter that both sides keep.
 *
 * Thread safety: seal(), open() and nonce() do not change the object, so one codec may be used from several threads.
 */
class FrameCodec {
public:
    /**
   * @param key  the 32 byte key of this direction
   * @throws std::invalid_argument when the key is not 32 bytes
   */
    explicit FrameCodec(ByteView key);

    /**
   * Makes a whole frame.
   *
   * @param counter    the number of this frame in its direction
   * @param plaintext  at most kMaxFramePlaintext bytes
   * @return the frame, ready to send
   * @throws std::invalid_argument when the plaintext is too long
   */
    Bytes seal(uint64_t counter, ByteView plaintext) const;

    /**
   * Opens a whole frame.
   *
   * @param counter    the number that the frame must have
   * @param frame      the frame as it was received
   * @param plaintext  receives the content, empty when the frame does not open
   * @return false when the frame has a wrong shape or fails the authentication check
   */
    bool open(uint64_t counter, ByteView frame, Bytes &plaintext) const;

    /** The nonce that belongs to a frame counter. */
    static std::array<uint8_t, 12> nonce(uint64_t counter);

private:
    Secret key_;
};

}  // namespace tectrosigner
