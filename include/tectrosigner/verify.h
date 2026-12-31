/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <array>
#include <memory>

#include "tectrosigner/bytes.h"

namespace tectrosigner {

/** The size of the message digest mu that the device signs, in bytes. */
constexpr size_t kMuBytes = 64;

/**
 * Computes the digest mu of a message, the value that the device signs. It is the pure ML-DSA-87 digest of FIPS 204,
 * with the context string and the signing public key of the signer in it. The device signs a mu without looking at how it was
 * made, so the host chooses the context.
 *
 * @param public_key  the 2592 byte signing public key of the signer
 * @param message     the data to sign
 * @param context     the context string, empty by default, at most 255 bytes
 * @throws std::invalid_argument when the key has the wrong size or the context is too long
 */
std::array<uint8_t, kMuBytes> compute_mu(ByteView public_key, ByteView message, ByteView context = ByteView());

/**
 * Computes the same mu as compute_mu() for a message that arrives in parts. Nothing is kept, so the size of the
 * message is not limited. compute_mu() is this class with one update().
 *
 * Thread safety: one thread at a time.
 */
class MuHasher {
public:
    /**
   * @param public_key  the 2592 byte signing public key of the signer
   * @param context     the context string, empty by default, at most 255 bytes
   * @throws std::invalid_argument when the key has the wrong size or the context is too long
   */
    MuHasher(ByteView public_key, ByteView context = ByteView());
    ~MuHasher();
    MuHasher(const MuHasher &) = delete;
    MuHasher &operator=(const MuHasher &) = delete;
    MuHasher(MuHasher &&) noexcept;
    MuHasher &operator=(MuHasher &&) noexcept;

    /** Adds a part of the message. */
    void update(ByteView message);

    /**
   * Ends the digest. Call it once.
   *
   * @return mu
   */
    std::array<uint8_t, kMuBytes> finish();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/**
 * Checks a signature against a mu that is made already (see MuHasher).
 *
 * @param public_key  the 2592 byte signing public key
 * @return true when the signature verifies, false when it does not
 * @throws std::invalid_argument when the key or mu has the wrong size
 */
bool verify_mu(ByteView public_key, ByteView mu, ByteView signature);

/**
 * Checks an ML-DSA-87 signature over a message and a context string with OpenSSL. No device is needed.
 *
 * @param public_key  the 2592 byte signing public key
 * @param message     the signed data
 * @param signature   the signature
 * @param context     the context string, empty by default, at most 255 bytes
 * @return true when the signature verifies, false when it does not
 * @throws std::invalid_argument when the key has the wrong size or the context is too long
 */
bool verify(ByteView public_key, ByteView message, ByteView signature, ByteView context = ByteView());

}  // namespace tectrosigner
