/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "tectrosigner/public_key_file.h"

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <memory>

#include "crypto/libctx.h"
#include "crypto/crypto.h"
#include "tectrosigner/status.h"
#include "tectrosigner/transport.h"

namespace tectrosigner {

PublicKeyFile PublicKeyFile::from_raw(ByteView raw) {
    if (raw.size() != crypto::kMlKem1024PublicKeyBytes) {
        throw Error(ErrorKind::KeyFile, "the device key file does not hold an ML-KEM-1024 key (wrong size)");
    }
    PublicKeyFile k;
    k.raw_.assign(raw.data(), raw.data() + raw.size());
    const auto digest = crypto::sha256(raw);
    static const char *hex = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        k.serial_ += hex[digest[i] >> 4];
        k.serial_ += hex[digest[i] & 15];
    }
    return k;
}

namespace {

/* Reads the PEM key from a stream and checks that it is the ML-KEM-1024 key of a device. */
PublicKeyFile parse_key(BIO *bio, const std::string &path) {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
            PEM_read_bio_PUBKEY_ex(bio, nullptr, nullptr, nullptr, crypto::library_context(), nullptr), EVP_PKEY_free);
    if (!key) {
        throw Error(ErrorKind::KeyFile, path + " is not a PEM file with a key (the device key file is one)");
    }
    if (!EVP_PKEY_is_a(key.get(), "ML-KEM-1024")) {
        throw Error(
                ErrorKind::KeyFile,
                path + " does not hold the ML-KEM-1024 key of a device (check that it is the device key file, not a "
                       "signing public key)");
    }
    size_t n = 0;
    if (EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &n) != 1) {
        throw Error(ErrorKind::KeyFile, "cannot read the key in " + path);
    }
    Bytes raw(n);
    if (EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PUB_KEY, raw.data(), raw.size(), &n) != 1) {
        throw Error(ErrorKind::KeyFile, "cannot read the key in " + path);
    }
    raw.resize(n);
    return PublicKeyFile::from_raw(raw);
}

}  // namespace

PublicKeyFile PublicKeyFile::load(const std::string &path) {
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new_file(path.c_str(), "r"), BIO_free);
    if (!bio) {
        throw IoError("cannot read " + path);
    }
    return parse_key(bio.get(), path);
}

PublicKeyFile PublicKeyFile::from_pem(const std::string &pem, const std::string &name) {
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
    if (!bio) {
        throw IoError("cannot read " + name);
    }
    return parse_key(bio.get(), name);
}

}  // namespace tectrosigner
