/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>

#include "keys.h"
#include "mldsa_vector.h"
#include "support.h"
#include "crypto/crypto.h"
#include "tectrosigner/verify.h"

using namespace tectrosigner;
using namespace tectrosigner::crypto;
using namespace tstest;

static Bytes unhex(const std::string &h) {
    Bytes out;
    for (size_t i = 0; i + 1 < h.size(); i += 2) {
        out.push_back(static_cast<uint8_t>(std::stoi(h.substr(i, 2), nullptr, 16)));
    }
    return out;
}

static std::string tohex(const uint8_t *p, size_t n) {
    static const char *d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) {
        s += d[p[i] >> 4];
        s += d[p[i] & 15];
    }
    return s;
}

static std::string tohex(const Bytes &b) {
    return tohex(b.data(), b.size());
}

template <size_t N>
static std::string tohex(const std::array<uint8_t, N> &a) {
    return tohex(a.data(), N);
}

/* ---- SHA-256 and SHAKE-256 (FIPS 180-4 and FIPS 202, values checked with Python hashlib) ---- */
static void test_hashes() {
    check(tohex(sha256(ByteView())) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "sha256 of the empty message");
    check(tohex(sha256(ByteView::text("abc"))) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "sha256 of abc");
    check(tohex(shake256({}, 64)) ==
                  "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
                  "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
          "shake256 of the empty message, 64 bytes");
    check(tohex(shake256({ByteView::text("abc")}, 32)) ==
                  "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739",
          "shake256 of abc, 32 bytes");
    check(shake256({ByteView::text("a"), ByteView::text("b"), ByteView(), ByteView::text("c")}, 100) ==
                  shake256({ByteView::text("abc")}, 100),
          "shake256 over parts equals one piece");
    check(shake256({ByteView::text("abc")}, 64).size() == 64, "shake256 output length");
}

/* ---- AES-256-GCM (test cases 13, 14 and 16 of the GCM specification by McGrew and Viega) ---- */
/* Test case 16 of the GCM specification: a key, a nonce, a message with AAD, and the expected ciphertext and tag. */
struct Gcm16 {
    Bytes key = unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    Bytes iv = unhex("cafebabefacedbaddecaf888");
    Bytes pt =
            unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                  "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
    Bytes aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    Bytes want =
            unhex("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                  "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
                  "76fc6ece0f4e1768cddf8853bb2d551b");
    Bytes sealed;
};

static Gcm16 test_gcm_known_answers() {
    Bytes zk(32, 0), zn(12, 0);
    /* Case 13: empty plaintext, no AAD */
    Bytes s = aes256gcm_seal(zk, zn, ByteView(), ByteView());
    check(tohex(s) == "530f8afbc74536b9a963b4f1c4cb738b", "gcm case 13 tag");
    /* Case 14: 16 zero bytes */
    Bytes z16(16, 0);
    s = aes256gcm_seal(zk, zn, ByteView(), z16);
    check(tohex(s) == "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919", "gcm case 14");
    /* Case 16: with AAD */
    Gcm16 g;
    g.sealed = aes256gcm_seal(g.key, g.iv, g.aad, g.pt);
    check(g.sealed == g.want, "gcm case 16 ciphertext and tag");
    Bytes back;
    check(aes256gcm_open(g.key, g.iv, g.aad, g.sealed, back) && back == g.pt, "gcm case 16 opens");
    return g;
}

/* every kind of damage is refused and leaves nothing */
static void test_gcm_damage(const Gcm16 &g) {
    const Bytes &key = g.key, &iv = g.iv, &aad = g.aad, &s = g.sealed;
    Bytes back;
    Bytes bad = s;
    bad[0] ^= 1;
    check(!aes256gcm_open(key, iv, aad, bad, back) && back.empty(), "flipped ciphertext bit");
    bad = s;
    bad.back() ^= 0x80;
    check(!aes256gcm_open(key, iv, aad, bad, back), "flipped tag bit");
    Bytes aad2 = aad;
    aad2[3] ^= 1;
    check(!aes256gcm_open(key, iv, aad2, s, back), "changed AAD");
    Bytes iv2 = iv;
    iv2[11] ^= 1;
    check(!aes256gcm_open(key, iv2, aad, s, back), "changed nonce");
    Bytes key2 = key;
    key2[31] ^= 1;
    check(!aes256gcm_open(key2, iv, aad, s, back), "changed key");
    check(!aes256gcm_open(key, iv, aad, ByteView(s.data(), 15), back), "shorter than a tag");
    check(!aes256gcm_open(key, iv, aad, ByteView(s.data(), s.size() - 1), back), "truncated");
}

/* empty plaintext with AAD, a long message, and wrong sizes (which are programming errors) */
static void test_gcm_sizes(const Gcm16 &g) {
    const Bytes &key = g.key, &iv = g.iv, &aad = g.aad, &pt = g.pt;
    Bytes back;
    Bytes e = aes256gcm_seal(key, iv, aad, ByteView());
    check(e.size() == 16 && aes256gcm_open(key, iv, aad, e, back) && back.empty(), "empty plaintext with AAD");
    Bytes big(16000);
    for (size_t i = 0; i < big.size(); i++) {
        big[i] = static_cast<uint8_t>(i * 7 + 1);
    }
    Bytes bs = aes256gcm_seal(key, iv, aad, big);
    check(bs.size() == big.size() + 16 && aes256gcm_open(key, iv, aad, bs, back) && back == big,
          "16000 byte roundtrip");

    bool threw = false;
    try {
        aes256gcm_seal(Bytes(31), iv, aad, pt);
    } catch (const std::invalid_argument &) {
        threw = true;
    }
    check(threw, "31 byte key throws");
    threw = false;
    try {
        aes256gcm_seal(key, Bytes(8), aad, pt);
    } catch (const std::invalid_argument &) {
        threw = true;
    }
    check(threw, "8 byte nonce throws");
}

static void test_gcm() {
    const Gcm16 g = test_gcm_known_answers();
    test_gcm_damage(g);
    test_gcm_sizes(g);
}

/* ---- ML-KEM-1024: encapsulate with the wrapper, decapsulate with OpenSSL itself ---- */
static void test_mlkem() {
    Key k(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-1024"));
    check(k != nullptr, "ML-KEM-1024 key generation");
    if (!k) {
        return;
    }
    Bytes pk = raw_public(k.get());
    check(pk.size() == kMlKem1024PublicKeyBytes, "ML-KEM-1024 public key is 1568 bytes");

    KemResult r = mlkem1024_encapsulate(pk);
    check(r.ciphertext.size() == kMlKem1024CiphertextBytes, "ciphertext is 1568 bytes");

    std::unique_ptr<EVP_PKEY_CTX, void (*)(EVP_PKEY_CTX *)> dc(EVP_PKEY_CTX_new_from_pkey(nullptr, k.get(), nullptr),
                                                               EVP_PKEY_CTX_free);
    uint8_t ss[32];
    size_t sl = sizeof ss;
    bool ok = dc && EVP_PKEY_decapsulate_init(dc.get(), nullptr) == 1 &&
              EVP_PKEY_decapsulate(dc.get(), ss, &sl, r.ciphertext.data(), r.ciphertext.size()) == 1 && sl == 32;
    check(ok && std::memcmp(ss, r.secret.data(), 32) == 0, "decapsulation gives the same secret");

    KemResult r2 = mlkem1024_encapsulate(pk);
    check(r2.ciphertext != r.ciphertext && r2.secret != r.secret, "two encapsulations differ");

    /* a changed ciphertext decapsulates to another secret (implicit rejection) */
    Bytes ct = r.ciphertext;
    ct[100] ^= 1;
    sl = sizeof ss;
    bool ok2 = EVP_PKEY_decapsulate(dc.get(), ss, &sl, ct.data(), ct.size()) == 1;
    check(ok2 && std::memcmp(ss, r.secret.data(), 32) != 0, "changed ciphertext gives another secret");

    bool threw = false;
    try {
        mlkem1024_encapsulate(Bytes(1567));
    } catch (const std::invalid_argument &) {
        threw = true;
    }
    check(threw, "ML-KEM public key of the wrong size throws");
}

/* ---- ML-DSA-87: sign with OpenSSL itself, verify with the wrapper ---- */
static Bytes mldsa_sign(EVP_PKEY *k, const Bytes &msg) {
    std::unique_ptr<EVP_MD_CTX, void (*)(EVP_MD_CTX *)> c(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    size_t n = 0;
    static const uint8_t none = 0;
    if (!c || EVP_DigestSignInit_ex(c.get(), nullptr, nullptr, nullptr, nullptr, k, nullptr) != 1) {
        return {};
    }
    if (EVP_DigestSign(c.get(), nullptr, &n, msg.empty() ? &none : msg.data(), msg.size()) != 1) {
        return {};
    }
    Bytes sig(n);
    if (EVP_DigestSign(c.get(), sig.data(), &n, msg.empty() ? &none : msg.data(), msg.size()) != 1) {
        return {};
    }
    sig.resize(n);
    return sig;
}

static void test_mldsa() {
    Key k(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87"));
    Key k2(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87"));
    check(k && k2, "ML-DSA-87 key generation");
    if (!k || !k2) {
        return;
    }
    Bytes pk = raw_public(k.get()), pk2 = raw_public(k2.get());
    check(pk.size() == kMlDsa87PublicKeyBytes, "ML-DSA-87 public key is 2592 bytes");

    Bytes msg(1000);
    for (size_t i = 0; i < msg.size(); i++) {
        msg[i] = static_cast<uint8_t>(i * 13 + 5);
    }
    Bytes sig = mldsa_sign(k.get(), msg);
    check(sig.size() == kMlDsa87SignatureBytes, "signature is 4627 bytes");

    check(mldsa87_verify(pk, msg, sig), "a good signature verifies");
    Bytes m2 = msg;
    m2[500] ^= 1;
    check(!mldsa87_verify(pk, m2, sig), "a changed message fails");
    Bytes s2 = sig;
    s2[1000] ^= 1;
    check(!mldsa87_verify(pk, msg, s2), "a changed signature fails");
    check(!mldsa87_verify(pk2, msg, sig), "another public key fails");
    check(!mldsa87_verify(pk, msg, ByteView(sig.data(), sig.size() - 1)), "a short signature fails");
    check(!mldsa87_verify(pk, msg, Bytes(kMlDsa87SignatureBytes, 0)), "an all zero signature fails");

    Bytes empty;
    Bytes se = mldsa_sign(k.get(), empty);
    check(mldsa87_verify(pk, empty, se), "a signature of the empty message verifies");
    check(!mldsa87_verify(pk, msg, se), "the signature of another message fails");

    bool threw = false;
    try {
        mldsa87_verify(Bytes(2591), msg, sig);
    } catch (const std::invalid_argument &) {
        threw = true;
    }
    check(threw, "ML-DSA public key of the wrong size throws");
}

/* ---- ML-DSA-87 known answer made with OpenSSL 3.5 (public key, message and signature, no secret) ---- */
static void test_mldsa_known_answer() {
    using namespace tectrosigner_test;
    Bytes pk(kv_mldsa_pk, kv_mldsa_pk + sizeof kv_mldsa_pk);
    Bytes msg(kv_mldsa_msg, kv_mldsa_msg + sizeof kv_mldsa_msg);
    Bytes sig(kv_mldsa_sig, kv_mldsa_sig + sizeof kv_mldsa_sig);
    check(mldsa87_verify(pk, msg, sig), "known answer verifies");

    /* one bit changed anywhere is refused: first, middle and last byte of each part, and every bit of the first byte */
    const size_t msg_pos[] = {0, msg.size() / 2, msg.size() - 1};
    const size_t sig_pos[] = {0, 32, sig.size() / 2, sig.size() - 1};
    const size_t pk_pos[] = {0, 31, 32, pk.size() / 2, pk.size() - 1};
    bool all_msg = true, all_sig = true, all_pk = true;
    for (size_t i : msg_pos) {
        for (int b = 0; b < 8; b++) {
            Bytes m = msg;
            m[i] ^= static_cast<uint8_t>(1 << b);
            all_msg = all_msg && !mldsa87_verify(pk, m, sig);
        }
    }
    for (size_t i : sig_pos) {
        for (int b = 0; b < 8; b++) {
            Bytes x = sig;
            x[i] ^= static_cast<uint8_t>(1 << b);
            all_sig = all_sig && !mldsa87_verify(pk, msg, x);
        }
    }
    for (size_t i : pk_pos) {
        for (int b = 0; b < 8; b++) {
            Bytes x = pk;
            x[i] ^= static_cast<uint8_t>(1 << b);
            all_pk = all_pk && !mldsa87_verify(x, msg, sig);
        }
    }
    check(all_msg, "known answer: one changed message bit is refused");
    check(all_sig, "known answer: one changed signature bit is refused");
    check(all_pk, "known answer: one changed public key bit is refused");
    check(!mldsa87_verify(pk, ByteView(msg.data(), msg.size() - 1), sig), "known answer: a shorter message is refused");
}

/* ---- the context string of ML-DSA ---- */

struct PkeyDeleter {
    void operator()(EVP_PKEY *p) const { EVP_PKEY_free(p); }
};

/* A signature of OpenSSL itself: pure ML-DSA-87 over the message with a context string. */
static Bytes openssl_sign_with_context(EVP_PKEY *key, ByteView msg, ByteView context) {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> c(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    static const uint8_t none = 0;
    OSSL_PARAM p[2] = {
            OSSL_PARAM_construct_octet_string(
                    "context-string", const_cast<uint8_t *>(context.size() ? context.data() : &none), context.size()),
            OSSL_PARAM_construct_end()};
    EVP_DigestSignInit_ex(c.get(), nullptr, nullptr, nullptr, nullptr, key, p);
    size_t n = 0;
    EVP_DigestSign(c.get(), nullptr, &n, msg.data(), msg.size());
    Bytes sig(n);
    EVP_DigestSign(c.get(), sig.data(), &n, msg.data(), msg.size());
    sig.resize(n);
    return sig;
}

/* What the device does: it signs a mu (the external mu mode of OpenSSL). */
static Bytes openssl_sign_mu(EVP_PKEY *key, ByteView mu) {
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(nullptr, "ML-DSA-87", nullptr);
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> c(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr),
                                                                  EVP_PKEY_CTX_free);
    int flag = 1;
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_int("mu", &flag), OSSL_PARAM_construct_end()};
    EVP_PKEY_sign_message_init(c.get(), alg, p);
    size_t n = 0;
    EVP_PKEY_sign(c.get(), nullptr, &n, mu.data(), mu.size());
    Bytes sig(n);
    EVP_PKEY_sign(c.get(), sig.data(), &n, mu.data(), mu.size());
    sig.resize(n);
    EVP_SIGNATURE_free(alg);
    return sig;
}

/* A fresh ML-DSA-87 key, a message and three context strings for the tests of contexts. */
struct ContextFixture {
    std::unique_ptr<EVP_PKEY, PkeyDeleter> key{EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87")};
    Bytes pk;
    const std::string text = "a message for the context tests";
    const std::string abc = "abc";
    const Bytes ctx_abc{abc.begin(), abc.end()};
    const Bytes ctx_255 = Bytes(255, 0x5A);
    const Bytes ctx_256 = Bytes(256, 0x5A);

    ContextFixture() {
        size_t n = 0;
        EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &n);
        pk.resize(n);
        EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PUB_KEY, pk.data(), pk.size(), &n);
    }

    ByteView msg() const { return ByteView(reinterpret_cast<const uint8_t *>(text.data()), text.size()); }
};

/* mu is built as the standard says: SHAKE-256(tr || 0 || len || context || M) */
static void test_mu_follows_standard(const ContextFixture &f) {
    const Bytes &pk = f.pk;
    const ByteView msg = f.msg();
    Bytes tr = shake256({pk}, 64);
    const uint8_t head_abc[2] = {0, 3};
    Bytes expect = shake256({tr, ByteView(head_abc, 2), f.ctx_abc, msg}, 64);
    auto mu_abc = compute_mu(pk, msg, f.ctx_abc);
    check(std::memcmp(mu_abc.data(), expect.data(), 64) == 0, "mu with a context follows FIPS 204");
    check(compute_mu(pk, msg) == compute_mu(pk, msg, ByteView()), "no context is the empty context");
    check(compute_mu(pk, msg) != mu_abc, "a context changes mu");
    check(compute_mu(pk, msg, f.ctx_abc) != compute_mu(pk, msg, f.ctx_255), "two contexts give two values of mu");
    const uint8_t head_empty[2] = {0, 0};
    Bytes expect_empty = shake256({tr, ByteView(head_empty, 2), msg}, 64);
    check(std::memcmp(compute_mu(pk, msg).data(), expect_empty.data(), 64) == 0, "the empty context is the old mu");
}

static void test_context_length_limit(const ContextFixture &f) {
    const Bytes &pk = f.pk;
    const ByteView msg = f.msg();
    bool too_long = false, verify_too_long = false;
    try {
        compute_mu(pk, msg, f.ctx_256);
    } catch (const std::invalid_argument &) {
        too_long = true;
    }
    try {
        mldsa87_verify(pk, msg, Bytes(kMlDsa87SignatureBytes), f.ctx_256);
    } catch (const std::invalid_argument &) {
        verify_too_long = true;
    }
    check(too_long && verify_too_long, "a context of 256 bytes is refused by compute_mu and by verify");
    check(compute_mu(pk, msg, f.ctx_255) == compute_mu(pk, msg, f.ctx_255), "a context of 255 bytes is accepted");
}

/* OpenSSL signs with a context, and the library verifies with the same context and not with another */
static void test_signatures_with_context(const ContextFixture &f) {
    const Bytes &pk = f.pk;
    const ByteView msg = f.msg();
    const Bytes &ctx_abc = f.ctx_abc, &ctx_255 = f.ctx_255;
    for (const Bytes *ctx : {static_cast<const Bytes *>(nullptr), &ctx_abc, &ctx_255}) {
        const ByteView c = ctx ? ByteView(*ctx) : ByteView();
        const std::string name = ctx ? std::to_string(ctx->size()) + " bytes" : "empty";
        Bytes sig = openssl_sign_with_context(f.key.get(), msg, c);
        check(sig.size() == kMlDsa87SignatureBytes, "OpenSSL signs (context " + name + ")");
        check(mldsa87_verify(pk, msg, sig, c), "verify accepts a signature of OpenSSL with its context (" + name + ")");
        check(verify(pk, msg, sig, c), "verify() accepts it too");
        if (ctx) {
            check(!mldsa87_verify(pk, msg, sig), "...and refuses it without the context (" + name + ")");
            check(!mldsa87_verify(pk, msg, sig, ctx_abc.size() == ctx->size() ? ctx_255 : ctx_abc),
                  "...and refuses it with another context (" + name + ")");
        } else {
            check(!mldsa87_verify(pk, msg, sig, ctx_abc), "a signature without a context is refused with a context");
        }

        /* the way of the device: sign the mu that the host computed, then verify as usual */
        auto mu = compute_mu(pk, msg, c);
        Bytes dev_sig = openssl_sign_mu(f.key.get(), ByteView(mu));
        check(mldsa87_verify(pk, msg, dev_sig, c), "a signature over mu verifies with the context (" + name + ")");
        check(!mldsa87_verify(pk, ByteView(reinterpret_cast<const uint8_t *>("other"), 5), dev_sig, c),
              "...and not for another message (" + name + ")");
    }
}

static void test_mldsa_context() {
    ContextFixture f;
    check(f.pk.size() == kMlDsa87PublicKeyBytes, "a new ML-DSA-87 key has a 2592 byte public key");
    test_mu_follows_standard(f);
    test_context_length_limit(f);
    test_signatures_with_context(f);
}

/* ---- streaming: SHAKE-256 and mu in parts ---- */

/* The data, the key and the contexts of the tests of parts. */
struct StreamFixture {
    Bytes data = Bytes(5000);
    std::unique_ptr<EVP_PKEY, PkeyDeleter> key{EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87")};
    Bytes pk;
    const Bytes ctx_abc = {'a', 'b', 'c'};
    const Bytes ctx_255 = Bytes(255, 'q');

    StreamFixture() {
        for (size_t i = 0; i < data.size(); i++) {
            data[i] = static_cast<uint8_t>(i * 131 + 17);
        }
        size_t n = 0;
        EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &n);
        pk.resize(n);
        EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PUB_KEY, pk.data(), pk.size(), &n);
    }
};

/* SHAKE-256 in parts is SHAKE-256 of the whole, for every way of cutting it */
static void test_shake_in_parts(const StreamFixture &f) {
    const Bytes &data = f.data;
    const Bytes whole = shake256({data}, 64);
    for (size_t step : {size_t(1), size_t(7), size_t(135), size_t(136), size_t(137), size_t(1000), size_t(5000)}) {
        Shake256 s;
        for (size_t at = 0; at < data.size(); at += step) {
            s.update(ByteView(data.data() + at, std::min(step, data.size() - at)));
        }
        s.update(ByteView());
        check(s.finish(64) == whole, "SHAKE-256 in parts of " + std::to_string(step) + " bytes");
    }
    Shake256 once;
    once.update(data);
    once.finish(32);
    bool twice = false, after = false;
    try {
        once.finish(32);
    } catch (const std::logic_error &) {
        twice = true;
    }
    try {
        once.update(data);
    } catch (const std::logic_error &) {
        after = true;
    }
    check(twice && after, "a finished SHAKE-256 refuses more");
}

/* mu in parts is compute_mu, for messages around the block size of SHAKE-256 and for contexts */
static void test_mu_in_parts(const StreamFixture &f) {
    const Bytes &data = f.data, &pk = f.pk;
    for (const Bytes *ctx : {static_cast<const Bytes *>(nullptr), &f.ctx_abc, &f.ctx_255}) {
        const ByteView c = ctx ? ByteView(*ctx) : ByteView();
        for (size_t len : {size_t(0), size_t(1), size_t(135), size_t(136), size_t(137), size_t(5000)}) {
            const ByteView msg(data.data(), len);
            const auto want = compute_mu(pk, msg, c);
            for (size_t step : {size_t(1), size_t(100), size_t(4096)}) {
                MuHasher h(pk, c);
                for (size_t at = 0; at < len; at += step) {
                    h.update(ByteView(data.data() + at, std::min(step, len - at)));
                }
                check(h.finish() == want,
                      "mu in parts of " + std::to_string(step) + " for " + std::to_string(len) + " bytes");
            }
        }
    }
    bool bad_key = false, bad_ctx = false;
    try {
        MuHasher h(ByteView(pk.data(), 100));
    } catch (const std::invalid_argument &) {
        bad_key = true;
    }
    try {
        MuHasher h(pk, f.ctx_255.empty() ? ByteView() : ByteView(Bytes(256, 'x')));
    } catch (const std::invalid_argument &) {
        bad_ctx = true;
    }
    check(bad_key && bad_ctx, "MuHasher refuses a public key of the wrong size and a context of 256 bytes");
}

/* verify_mu. The signature that OpenSSL makes on its own (it makes its own mu inside) must verify against the mu of
 * the library: that shows that mu is the mu of the standard, with and without a context. */
static void test_verify_mu(const StreamFixture &f) {
    const Bytes &pk = f.pk;
    const std::string text = "a message that is signed by OpenSSL alone";
    const ByteView msg(reinterpret_cast<const uint8_t *>(text.data()), text.size());
    for (const Bytes *ctx : {static_cast<const Bytes *>(nullptr), &f.ctx_abc, &f.ctx_255}) {
        const ByteView c = ctx ? ByteView(*ctx) : ByteView();
        const Bytes sig = openssl_sign_with_context(f.key.get(), msg, c);
        const auto mu = compute_mu(pk, msg, c);
        check(verify_mu(pk, ByteView(mu), sig),
              "a signature of OpenSSL verifies against the mu of the library (context " +
                      std::string(ctx ? std::to_string(ctx->size()) : "empty") + ")");
        auto wrong = mu;
        wrong[5] ^= 1;
        check(!verify_mu(pk, ByteView(wrong), sig), "...and not against another mu");
        const Bytes dev_sig = openssl_sign_mu(f.key.get(), ByteView(mu));
        check(verify_mu(pk, ByteView(mu), dev_sig), "a signature over mu verifies against it");
        Bytes damaged = dev_sig;
        damaged[900] ^= 1;
        check(!verify_mu(pk, ByteView(mu), damaged), "...and a damaged one does not");
    }
    const auto mu0 = compute_mu(pk, msg);
    check(!verify_mu(pk, ByteView(mu0), Bytes(100)), "a signature of the wrong size does not verify");
    bool short_mu = false;
    try {
        verify_mu(pk, ByteView(mu0.data(), 63), Bytes(kMlDsa87SignatureBytes));
    } catch (const std::invalid_argument &) {
        short_mu = true;
    }
    check(short_mu, "a mu of 63 bytes is refused");
}

static void test_streaming() {
    StreamFixture f;
    test_shake_in_parts(f);
    test_mu_in_parts(f);
    test_verify_mu(f);
}

int main() {
    test_hashes();
    test_gcm();
    test_mlkem();
    test_mldsa();
    test_mldsa_known_answer();
    test_mldsa_context();
    test_streaming();
    return summary("crypto");
}
