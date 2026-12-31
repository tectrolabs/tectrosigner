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
#include <initializer_list>
#include <memory>
#include <stdexcept>
#include <vector>

#include "tectrosigner/bytes.h"
#include "tectrosigner/status.h"

/**
 * The cryptographic building blocks of the library, all done with OpenSSL 3.5 or later. Expected outcomes are return
 * values (a failed tag check, a signature that does not verify). A wrong size of an argument throws
 * std::invalid_argument, and a failure inside OpenSSL throws tectrosigner::CryptoError (status.h).
 *
 * Thread safety: every function may be called from several threads. The classes are used by one thread at a time.
 */
namespace tectrosigner {

namespace crypto {

/** The size of a SHA-256 digest, in bytes. */
constexpr size_t kSha256Bytes = 32;
/** The size of an ML-KEM-1024 public key, in bytes. */
constexpr size_t kMlKem1024PublicKeyBytes = 1568;
/** The size of an ML-KEM-1024 ciphertext, in bytes. */
constexpr size_t kMlKem1024CiphertextBytes = 1568;
/** The size of the shared secret of ML-KEM-1024, in bytes. */
constexpr size_t kMlKem1024SharedSecretBytes = 32;
/** The size of an ML-DSA-87 public key, in bytes. */
constexpr size_t kMlDsa87PublicKeyBytes = 2592;
/** The size of an ML-DSA-87 signature, in bytes. */
constexpr size_t kMlDsa87SignatureBytes = 4627;
/** The longest ML-DSA context string, in bytes (FIPS 204). */
constexpr size_t kMlDsaMaxContextBytes = 255;
/** The size of the message digest mu that ML-DSA signs, in bytes. */
constexpr size_t kMlDsaMuBytes = 64;
/** The size of an AES-256 key, in bytes. */
constexpr size_t kAes256KeyBytes = 32;
/** The size of an AES-GCM nonce, in bytes. */
constexpr size_t kGcmNonceBytes = 12;
/** The size of an AES-GCM authentication tag, in bytes. */
constexpr size_t kGcmTagBytes = 16;

/** Overwrites memory in a way that the compiler cannot remove. */
void cleanse(void *p, size_t n);

/** Overwrites the content of a buffer. */
inline void cleanse(Bytes &b) {
    cleanse(b.data(), b.size());
}

/** The SHA-256 digest of the data. */
std::array<uint8_t, kSha256Bytes> sha256(ByteView data);

/**
 * SHAKE-256 over the parts, taken one after the other.
 *
 * @param parts    the input, in order
 * @param out_len  the number of output bytes
 */
Bytes shake256(std::initializer_list<ByteView> parts, size_t out_len);

/** The result of an ML-KEM-1024 encapsulation. */
struct KemResult {
    Bytes ciphertext;                                        /* 1568 bytes, sent to the owner of the key */
    std::array<uint8_t, kMlKem1024SharedSecretBytes> secret; /* 32 bytes, known to both sides */
};

/**
 * SHAKE-256 over data that arrives in parts: call update() any number of times, then finish() once. The result is the
 * same as shake256() of the parts joined.
 *
 * Thread safety: one thread at a time.
 */
class Shake256 {
public:
    Shake256();
    ~Shake256();
    Shake256(const Shake256 &) = delete;
    Shake256 &operator=(const Shake256 &) = delete;

    /**
   * Adds data to the hash.
   *
   * @throws std::logic_error when finish() was called already
   */
    void update(ByteView data);

    /**
   * Ends the hash.
   *
   * @param out_len  the number of output bytes
   * @throws std::logic_error when finish() was called already
   */
    Bytes finish(size_t out_len);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/**
 * ML-KEM-1024 encapsulation to a public key.
 *
 * @param public_key  the 1568 byte key
 * @return the ciphertext and the shared secret
 * @throws std::invalid_argument when the key has the wrong size
 * @throws CryptoError when OpenSSL fails
 */
KemResult mlkem1024_encapsulate(ByteView public_key);

/**
 * Verifies an ML-DSA-87 signature over a message and a context string.
 *
 * @param public_key  the 2592 byte key
 * @param message     the signed data
 * @param signature   the signature
 * @param context     the context string, empty by default, at most 255 bytes
 * @return true when the signature verifies, false when it does not (also for a signature of the wrong size)
 * @throws std::invalid_argument when the key has the wrong size or the context is too long
 */
bool mldsa87_verify(ByteView public_key, ByteView message, ByteView signature, ByteView context = ByteView());

/**
 * Verifies an ML-DSA-87 signature over a message digest mu that is made already (see compute_mu).
 *
 * @param public_key  the 2592 byte key
 * @param mu          the 64 byte digest, which has the context string of the message in it
 * @param signature   the signature
 * @return true when the signature verifies, false when it does not
 * @throws std::invalid_argument when the key or mu has the wrong size
 */
bool mldsa87_verify_mu(ByteView public_key, ByteView mu, ByteView signature);

/**
 * Encrypts and authenticates with AES-256-GCM.
 *
 * @return the ciphertext followed by the 16 byte tag
 */
Bytes aes256gcm_seal(ByteView key, ByteView nonce, ByteView aad, ByteView plaintext);

/**
 * Checks and decrypts with AES-256-GCM.
 *
 * @param ciphertext_and_tag  the output of aes256gcm_seal
 * @param plaintext           receives the data, left empty when the tag does not match
 * @return false when the tag does not match
 */
bool aes256gcm_open(ByteView key, ByteView nonce, ByteView aad, ByteView ciphertext_and_tag, Bytes &plaintext);

}  // namespace crypto
}  // namespace tectrosigner
