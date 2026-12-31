/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "crypto/crypto.h"

#include "crypto/libctx.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>

namespace tectrosigner {

namespace crypto {
namespace {

struct MdCtxDel {
    void operator()(EVP_MD_CTX *p) const { EVP_MD_CTX_free(p); }
};

struct CipherCtxDel {
    void operator()(EVP_CIPHER_CTX *p) const { EVP_CIPHER_CTX_free(p); }
};

struct PkeyDel {
    void operator()(EVP_PKEY *p) const { EVP_PKEY_free(p); }
};

struct PkeyCtxDel {
    void operator()(EVP_PKEY_CTX *p) const { EVP_PKEY_CTX_free(p); }
};

using MdCtx = std::unique_ptr<EVP_MD_CTX, MdCtxDel>;
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDel>;
using Pkey = std::unique_ptr<EVP_PKEY, PkeyDel>;
using PkeyCtx = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDel>;

[[noreturn]] void fail(const char *what) {
    throw CryptoError(std::string("OpenSSL failed: ") + what);
}

void need_size(ByteView v, size_t n, const char *what) {
    if (v.size() != n) {
        throw std::invalid_argument(std::string("wrong size of ") + what);
    }
}

/* The algorithms, fetched once from the private library context. */
const EVP_MD *md_sha256() {
    static const EVP_MD *md = EVP_MD_fetch(library_context(), "SHA256", nullptr);
    if (!md) {
        fail("SHA-256 is not available");
    }
    return md;
}

const EVP_MD *md_shake256() {
    static const EVP_MD *md = EVP_MD_fetch(library_context(), "SHAKE-256", nullptr);
    if (!md) {
        fail("SHAKE-256 is not available");
    }
    return md;
}

const EVP_CIPHER *cipher_aes256gcm() {
    static const EVP_CIPHER *c = EVP_CIPHER_fetch(library_context(), "AES-256-GCM", nullptr);
    if (!c) {
        fail("AES-256-GCM is not available");
    }
    return c;
}

Pkey import_public(const char *alg, ByteView pk) {
    EVP_PKEY *k = EVP_PKEY_new_raw_public_key_ex(library_context(), alg, nullptr, pk.data(), pk.size());
    if (!k) {
        fail("import of a public key");
    }
    return Pkey(k);
}

}  // namespace

OSSL_LIB_CTX *library_context() {
    /* Never freed, because a program may still run threads when it ends. */
    static OSSL_LIB_CTX *ctx = [] {
        OSSL_LIB_CTX *c = OSSL_LIB_CTX_new();
        if (!c || !OSSL_PROVIDER_load(c, "default")) {
            fail("the private OpenSSL library context");
        }
        return c;
    }();
    return ctx;
}

void cleanse(void *p, size_t n) {
    if (p && n) {
        OPENSSL_cleanse(p, n);
    }
}

std::array<uint8_t, kSha256Bytes> sha256(ByteView data) {
    std::array<uint8_t, kSha256Bytes> out{};
    unsigned int n = 0;
    static const uint8_t none = 0;
    if (EVP_Digest(data.size() ? data.data() : &none, data.size(), out.data(), &n, md_sha256(), nullptr) != 1 ||
        n != kSha256Bytes) {
        fail("SHA-256");
    }
    return out;
}

struct Shake256::Impl {
    MdCtx ctx;
    bool done = false;
};

Shake256::Shake256() : impl_(new Impl) {
    impl_->ctx.reset(EVP_MD_CTX_new());
    if (!impl_->ctx || EVP_DigestInit_ex(impl_->ctx.get(), md_shake256(), nullptr) != 1) {
        fail("SHAKE-256 init");
    }
}

Shake256::~Shake256() = default;

void Shake256::update(ByteView data) {
    if (impl_->done) {
        throw std::logic_error("SHAKE-256 was finished already");
    }
    if (data.size() && EVP_DigestUpdate(impl_->ctx.get(), data.data(), data.size()) != 1) {
        fail("SHAKE-256 update");
    }
}

Bytes Shake256::finish(size_t out_len) {
    if (impl_->done) {
        throw std::logic_error("SHAKE-256 was finished already");
    }
    impl_->done = true;
    Bytes out(out_len);
    if (out_len && EVP_DigestFinalXOF(impl_->ctx.get(), out.data(), out_len) != 1) {
        fail("SHAKE-256 final");
    }
    return out;
}

Bytes shake256(std::initializer_list<ByteView> parts, size_t out_len) {
    Shake256 s;
    for (const ByteView &p : parts) {
        s.update(p);
    }
    return s.finish(out_len);
}

KemResult mlkem1024_encapsulate(ByteView public_key) {
    need_size(public_key, kMlKem1024PublicKeyBytes, "the ML-KEM-1024 public key");
    Pkey key = import_public("ML-KEM-1024", public_key);
    PkeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(library_context(), key.get(), nullptr));
    if (!ctx || EVP_PKEY_encapsulate_init(ctx.get(), nullptr) != 1) {
        fail("ML-KEM init");
    }
    size_t ct_len = 0, ss_len = 0;
    if (EVP_PKEY_encapsulate(ctx.get(), nullptr, &ct_len, nullptr, &ss_len) != 1) {
        fail("ML-KEM sizes");
    }
    if (ct_len != kMlKem1024CiphertextBytes || ss_len != kMlKem1024SharedSecretBytes) {
        fail("ML-KEM sizes are not those of ML-KEM-1024");
    }
    KemResult r;
    r.ciphertext.resize(ct_len);
    if (EVP_PKEY_encapsulate(ctx.get(), r.ciphertext.data(), &ct_len, r.secret.data(), &ss_len) != 1) {
        fail("ML-KEM encapsulation");
    }
    return r;
}

bool mldsa87_verify(ByteView public_key, ByteView message, ByteView signature, ByteView context) {
    need_size(public_key, kMlDsa87PublicKeyBytes, "the ML-DSA-87 public key");
    if (context.size() > kMlDsaMaxContextBytes) {
        throw std::invalid_argument("the context string of ML-DSA is at most 255 bytes");
    }
    if (signature.size() != kMlDsa87SignatureBytes) {
        return false;
    }
    Pkey key = import_public("ML-DSA-87", public_key);
    MdCtx ctx(EVP_MD_CTX_new());
    static const uint8_t none = 0;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(
            "context-string", const_cast<uint8_t *>(context.size() ? context.data() : &none), context.size());
    params[1] = OSSL_PARAM_construct_end();
    if (!ctx ||
        EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, library_context(), nullptr, key.get(), params) != 1) {
        fail("ML-DSA verify init");
    }
    int rc = EVP_DigestVerify(ctx.get(), signature.data(), signature.size(), message.size() ? message.data() : &none,
                              message.size());
    /* a negative value is a malformed signature, which fails like a bad one */
    return rc == 1;
}

bool mldsa87_verify_mu(ByteView public_key, ByteView mu, ByteView signature) {
    need_size(public_key, kMlDsa87PublicKeyBytes, "the ML-DSA-87 public key");
    need_size(mu, kMlDsaMuBytes, "mu");
    if (signature.size() != kMlDsa87SignatureBytes) {
        return false;
    }
    Pkey key = import_public("ML-DSA-87", public_key);
    PkeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(library_context(), key.get(), nullptr));
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(library_context(), "ML-DSA-87", nullptr);
    if (!ctx || !alg) {
        fail("ML-DSA verify (mu) setup");
    }
    int flag = 1; /* the data is the mu already, OpenSSL must not hash it again */
    OSSL_PARAM params[2] = {OSSL_PARAM_construct_int("mu", &flag), OSSL_PARAM_construct_end()};
    const int init = EVP_PKEY_verify_message_init(ctx.get(), alg, params);
    EVP_SIGNATURE_free(alg);
    if (init != 1) {
        fail("ML-DSA verify (mu) init");
    }
    return EVP_PKEY_verify(ctx.get(), signature.data(), signature.size(), mu.data(), mu.size()) == 1;
}

Bytes aes256gcm_seal(ByteView key, ByteView nonce, ByteView aad, ByteView plaintext) {
    need_size(key, kAes256KeyBytes, "the AES-256 key");
    need_size(nonce, kGcmNonceBytes, "the GCM nonce");
    CipherCtx ctx(EVP_CIPHER_CTX_new());
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), cipher_aes256gcm(), nullptr, key.data(), nonce.data()) != 1) {
        fail("GCM seal init");
    }
    int n = 0;
    if (aad.size() && EVP_EncryptUpdate(ctx.get(), nullptr, &n, aad.data(), static_cast<int>(aad.size())) != 1) {
        fail("GCM seal aad");
    }
    Bytes out(plaintext.size() + kGcmTagBytes);
    int total = 0;
    if (plaintext.size()) {
        if (EVP_EncryptUpdate(ctx.get(), out.data(), &n, plaintext.data(), static_cast<int>(plaintext.size())) != 1) {
            fail("GCM seal data");
        }
        total = n;
    }
    if (EVP_EncryptFinal_ex(ctx.get(), out.data() + total, &n) != 1) {
        fail("GCM seal final");
    }
    total += n;
    if (static_cast<size_t>(total) != plaintext.size()) {
        fail("GCM seal length");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, kGcmTagBytes, out.data() + plaintext.size()) != 1) {
        fail("GCM seal tag");
    }
    return out;
}

bool aes256gcm_open(ByteView key, ByteView nonce, ByteView aad, ByteView ciphertext_and_tag, Bytes &plaintext) {
    need_size(key, kAes256KeyBytes, "the AES-256 key");
    need_size(nonce, kGcmNonceBytes, "the GCM nonce");
    plaintext.clear();
    if (ciphertext_and_tag.size() < kGcmTagBytes) {
        return false;
    }
    const size_t clen = ciphertext_and_tag.size() - kGcmTagBytes;
    CipherCtx ctx(EVP_CIPHER_CTX_new());
    if (!ctx || EVP_DecryptInit_ex(ctx.get(), cipher_aes256gcm(), nullptr, key.data(), nonce.data()) != 1) {
        fail("GCM open init");
    }
    int n = 0;
    if (aad.size() && EVP_DecryptUpdate(ctx.get(), nullptr, &n, aad.data(), static_cast<int>(aad.size())) != 1) {
        fail("GCM open aad");
    }
    Bytes out(clen);
    int total = 0;
    if (clen) {
        if (EVP_DecryptUpdate(ctx.get(), out.data(), &n, ciphertext_and_tag.data(), static_cast<int>(clen)) != 1) {
            fail("GCM open data");
        }
        total = n;
    }
    uint8_t tag[kGcmTagBytes];
    std::memcpy(tag, ciphertext_and_tag.data() + clen, kGcmTagBytes);
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, kGcmTagBytes, tag) != 1) {
        fail("GCM open tag");
    }
    if (EVP_DecryptFinal_ex(ctx.get(), out.data() + total, &n) <= 0) {
        cleanse(out);
        return false;
    }
    total += n;
    out.resize(static_cast<size_t>(total));
    plaintext = std::move(out);
    return true;
}

}  // namespace crypto
}  // namespace tectrosigner
