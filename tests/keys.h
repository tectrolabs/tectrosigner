/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* The keys that the tests of the fake device need: an ML-KEM-1024 key pair for the device, and its public key. */
#pragma once

#include <openssl/core_names.h>
#include <openssl/evp.h>

#include <memory>

#include "tectrosigner/bytes.h"
#include "tectrosigner/public_key_file.h"

namespace tstest {

struct KeyDel {
    void operator()(EVP_PKEY *p) const { EVP_PKEY_free(p); }
};

using Key = std::unique_ptr<EVP_PKEY, KeyDel>;

/* A new ML-KEM-1024 key pair, the key of a fake device. */
inline Key new_kem_key() {
    return Key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-1024"));
}

/* The raw bytes of the public key. */
inline tectrosigner::Bytes raw_public(EVP_PKEY *k) {
    size_t n = 0;
    EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &n);
    tectrosigner::Bytes out(n);
    EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, out.data(), out.size(), &n);
    out.resize(n);
    return out;
}

/* The public key file of a key pair, as the host has it. */
inline tectrosigner::PublicKeyFile public_key_file(EVP_PKEY *k) {
    return tectrosigner::PublicKeyFile::from_raw(raw_public(k));
}

}  // namespace tstest
