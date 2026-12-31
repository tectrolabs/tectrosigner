/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "tectrosigner/verify.h"

#include <algorithm>
#include <stdexcept>

#include "crypto/crypto.h"

namespace tectrosigner {
namespace {

constexpr size_t kTrBytes = 64; /* the hash of the public key that FIPS 204 puts in front of the message */

}  // namespace

struct MuHasher::Impl {
    crypto::Shake256 shake;
};

MuHasher::~MuHasher() = default;
MuHasher::MuHasher(MuHasher &&) noexcept = default;
MuHasher &MuHasher::operator=(MuHasher &&) noexcept = default;

MuHasher::MuHasher(ByteView pk, ByteView context) : impl_(new Impl) {
    if (pk.size() != crypto::kMlDsa87PublicKeyBytes) {
        throw std::invalid_argument("wrong size of the ML-DSA-87 public key");
    }
    if (context.size() > crypto::kMlDsaMaxContextBytes) {
        throw std::invalid_argument("the context string of ML-DSA is at most 255 bytes");
    }
    Bytes tr = crypto::shake256({pk}, kTrBytes);
    /* the pure variant of FIPS 204, with the context string */
    const uint8_t header[2] = {0x00, static_cast<uint8_t>(context.size())};
    impl_->shake.update(tr);
    impl_->shake.update(ByteView(header, 2));
    impl_->shake.update(context);
    crypto::cleanse(tr);
}

void MuHasher::update(ByteView message) {
    impl_->shake.update(message);
}

std::array<uint8_t, kMuBytes> MuHasher::finish() {
    Bytes mu = impl_->shake.finish(kMuBytes);
    std::array<uint8_t, kMuBytes> out;
    std::copy(mu.begin(), mu.end(), out.begin());
    return out;
}

std::array<uint8_t, kMuBytes> compute_mu(ByteView pk, ByteView message, ByteView context) {
    MuHasher h(pk, context);
    h.update(message);
    return h.finish();
}

bool verify_mu(ByteView public_key, ByteView mu, ByteView signature) {
    return crypto::mldsa87_verify_mu(public_key, mu, signature);
}

bool verify(ByteView public_key, ByteView message, ByteView signature, ByteView context) {
    return crypto::mldsa87_verify(public_key, message, signature, context);
}

}  // namespace tectrosigner
