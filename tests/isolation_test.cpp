/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/* The library must not use the OpenSSL providers or settings of the program that loads it. This test makes the default
 * OpenSSL context of the program unusable (it gets only the "null" provider, which has no algorithm at all) and then
 * uses the library. If the library used the default context, every call below would fail. The keys and signatures that the
 * library needs are made in a separate context of the test. */

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/provider.h>

#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>

#include "keys.h"
#include "support.h"
#include "crypto/crypto.h"
#include "core/frame.h"
#include "tectrosigner/public_key_file.h"
#include "tectrosigner/verify.h"

using namespace tectrosigner;
using namespace tstest;

/* Keys, a key file and a signature with a context, made in the test's own context. */
struct Fixture {
    OSSL_LIB_CTX *mine = nullptr;
    Key kem, dsa;
    Bytes kem_pk, dsa_pk, sig_ctx;
    std::string tmp_dir, pem_path;
    std::string text = "message";
    Bytes context = {'c', 't', 'x'};

    ByteView msg() const { return ByteView(reinterpret_cast<const uint8_t *>(text.data()), text.size()); }
};

static bool make_fixture(Fixture &f) {
    /* the test's own context, with the default provider, for what the library has to be given */
    f.mine = OSSL_LIB_CTX_new();
    OSSL_PROVIDER_load(f.mine, "default");
    f.kem = Key(EVP_PKEY_Q_keygen(f.mine, nullptr, "ML-KEM-1024"));
    f.dsa = Key(EVP_PKEY_Q_keygen(f.mine, nullptr, "ML-DSA-87"));
    f.kem_pk = raw_public(f.kem.get());
    f.dsa_pk = raw_public(f.dsa.get());
    f.tmp_dir = make_temp_dir("ts_isolation_");
    if (f.tmp_dir.empty()) {
        return false;
    }
    f.pem_path = f.tmp_dir + "/kem.pem";
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> b(BIO_new_file(f.pem_path.c_str(), "w"), BIO_free);
        PEM_write_bio_PUBKEY(b.get(), f.kem.get());
    }
    const ByteView msg = f.msg();
    {
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> c(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        OSSL_PARAM p[2] = {OSSL_PARAM_construct_octet_string("context-string", const_cast<uint8_t *>(f.context.data()),
                                                             f.context.size()),
                           OSSL_PARAM_construct_end()};
        EVP_DigestSignInit_ex(c.get(), nullptr, nullptr, f.mine, nullptr, f.dsa.get(), p);
        size_t n = 0;
        EVP_DigestSign(c.get(), nullptr, &n, msg.data(), msg.size());
        f.sig_ctx.resize(n);
        EVP_DigestSign(c.get(), f.sig_ctx.data(), &n, msg.data(), msg.size());
        f.sig_ctx.resize(n);
    }
    return true;
}

/* the hashes, the cipher and the frame codec */
static void test_symmetric_parts() {
    const auto digest = crypto::sha256(ByteView::text("abc"));
    const uint8_t want[4] = {0xba, 0x78, 0x16, 0xbf};
    check(std::equal(want, want + 4, digest.begin()), "SHA-256");
    check(crypto::shake256({ByteView::text("abc")}, 16).size() == 16, "SHAKE-256");
    {
        crypto::Shake256 s;
        s.update(ByteView::text("abc"));
        check(s.finish(16) == crypto::shake256({ByteView::text("abc")}, 16), "SHAKE-256 in parts");
    }
    const Bytes key32(32, 7), nonce12(12, 1);
    const Bytes sealed = crypto::aes256gcm_seal(key32, nonce12, ByteView::text("aad"), ByteView::text("plain text"));
    Bytes opened;
    check(crypto::aes256gcm_open(key32, nonce12, ByteView::text("aad"), sealed, opened) &&
                  opened == Bytes({'p', 'l', 'a', 'i', 'n', ' ', 't', 'e', 'x', 't'}),
          "AES-256-GCM");
}

/* the keys, the signatures and the key file */
static void test_asymmetric_parts(const Fixture &f) {
    const ByteView msg = f.msg();
    const crypto::KemResult kr = crypto::mlkem1024_encapsulate(f.kem_pk);
    check(kr.ciphertext.size() == 1568, "ML-KEM-1024 encapsulation");
    check(crypto::mldsa87_verify(f.dsa_pk, msg, f.sig_ctx, f.context), "ML-DSA-87 verification with a context");
    check(!crypto::mldsa87_verify(f.dsa_pk, msg, f.sig_ctx), "...and not without it");
    check(verify_mu(f.dsa_pk, compute_mu(f.dsa_pk, msg, f.context), f.sig_ctx), "ML-DSA-87 verification of a mu");
    const PublicKeyFile file = PublicKeyFile::load(f.pem_path);
    check(file.raw() == f.kem_pk && file.serial().size() == 16, "a PEM key file is read");
}

int main() {
    Fixture f;
    if (!make_fixture(f)) {
        std::printf("FAIL no temporary folder\n");
        return 1;
    }

    /* now the default context of the program is made useless */
    OSSL_PROVIDER *null_provider = OSSL_PROVIDER_load(nullptr, "null");
    check(null_provider != nullptr, "the null provider is loaded into the default context");
    EVP_MD *md = EVP_MD_fetch(nullptr, "SHA256", nullptr);
    check(md == nullptr, "in the default context of the program there is no SHA-256 now");
    EVP_MD_free(md);

    /* every part of the library still works */
    test_symmetric_parts();
    test_asymmetric_parts(f);
    FrameCodec codec(Bytes(32, 7));
    const Bytes frame = codec.seal(0, Bytes{1, 2, 3});
    check(!frame.empty(), "a frame is sealed");

    std::remove(f.pem_path.c_str());
    OSSL_PROVIDER_unload(null_provider);
    return summary("isolation");
}
