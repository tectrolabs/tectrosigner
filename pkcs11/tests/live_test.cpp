/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/* A test of the shared PKCS#11 module with a real device. It is not part of ctest.
 *
 *   pkcs11_live_test <module> sign <folder> <secrets file>
 *   pkcs11_live_test <module> verify <folder> <secrets file>
 *
 * The device must hold a key in slot 31 with the label "p11-test" and the folder must hold what the script of the
 * test put there (see below). The program only uses slot 31. Other keys of the device are neither used nor named.
 * The user PIN is the first line of the secrets file. It is checked for its length, passed to C_Login and never
 * printed.
 * The program stops at the first result that it did not expect.
 *
 * sign:    needs folder/msg.bin (the message) and folder/slot31.pub (the public key as tsigner wrote it).
 *          Signs with the module in four ways and checks the signatures with C_Verify and with the library.
 *          Writes folder/sig_plain.bin, sig_zero.bin, sig_plain2.bin and sig_ctx.bin.
 * verify:  needs folder/ts_sig.bin (a signature that tsigner made) and verifies it with C_Verify. */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#include "pkcs11/pkcs11.h"
#include "crypto/crypto.h"
#include "tectrosigner/verify.h"

using tectrosigner::Bytes;
using tectrosigner::ByteView;

static CK_FUNCTION_LIST_3_2 *g_f = nullptr;

[[noreturn]] static void stop(const std::string &why) {
    std::fprintf(stderr, "STOP %s\n", why.c_str());
    std::exit(1);
}

static void expect(CK_RV got, CK_RV want, const std::string &what) {
    if (got != want) {
        char text[200];
        std::snprintf(text, sizeof text, "%s: got 0x%lx, wanted 0x%lx", what.c_str(), static_cast<unsigned long>(got),
                      static_cast<unsigned long>(want));
        stop(text);
    }
    std::printf("PASS %s\n", what.c_str());
}

static void require(bool ok, const std::string &what) {
    if (!ok) {
        stop(what);
    }
    std::printf("PASS %s\n", what.c_str());
}

static Bytes read_file(const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        stop("cannot read " + path);
    }
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

static void write_file(const std::string &path, const Bytes &data) {
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!out) {
        stop("cannot write " + path);
    }
}

static std::string hex(const uint8_t *p, size_t n) {
    static const char *d = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < n; i++) {
        out.push_back(d[p[i] >> 4]);
        out.push_back(d[p[i] & 15]);
    }
    return out;
}

static CK_ATTRIBUTE attr(CK_ATTRIBUTE_TYPE type, const void *value, CK_ULONG len) {
    CK_ATTRIBUTE a;
    a.type = type;
    a.pValue = const_cast<void *>(value);
    a.ulValueLen = len;
    return a;
}

static Bytes get_attr(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE o, CK_ATTRIBUTE_TYPE type) {
    CK_ATTRIBUTE a = attr(type, nullptr, 0);
    CK_RV rv = g_f->C_GetAttributeValue(h, o, &a, 1);
    if (rv != CKR_OK) {
        stop("C_GetAttributeValue");
    }
    Bytes out(a.ulValueLen);
    a.pValue = out.data();
    rv = g_f->C_GetAttributeValue(h, o, &a, 1);
    if (rv != CKR_OK) {
        stop("C_GetAttributeValue (second call)");
    }
    return out;
}

/* the object of slot 31 with this class (and no other object is ever used) */
static CK_OBJECT_HANDLE find_slot31(CK_SESSION_HANDLE h, CK_OBJECT_CLASS cls) {
    const uint8_t id = 31;
    CK_ATTRIBUTE t[3] = {attr(CKA_CLASS, &cls, sizeof cls), attr(CKA_ID, &id, 1), attr(CKA_LABEL, "p11-test", 8)};
    expect(g_f->C_FindObjectsInit(h, t, 3), CKR_OK, "search for the object of slot 31");
    CK_OBJECT_HANDLE found[4];
    CK_ULONG n = 0;
    expect(g_f->C_FindObjects(h, found, 4, &n), CKR_OK, "read the search result");
    expect(g_f->C_FindObjectsFinal(h), CKR_OK, "end the search");
    require(n == 1, "exactly one object of slot 31 for the class");
    return found[0];
}

struct Opened {
    CK_SESSION_HANDLE h = 0;
    CK_SLOT_ID slot = 0;
};

static Opened start(const std::string &module, const std::string &secrets_path) {
#ifdef _WIN32
    void *m = reinterpret_cast<void *>(LoadLibraryA(module.c_str()));
    auto gi = reinterpret_cast<CK_RV (*)(CK_UTF8CHAR_PTR, CK_VERSION_PTR, CK_INTERFACE_PTR_PTR, CK_FLAGS)>(
            m ? reinterpret_cast<void *>(GetProcAddress(reinterpret_cast<HMODULE>(m), "C_GetInterface")) : nullptr);
#else
    void *m = dlopen(module.c_str(), RTLD_NOW | RTLD_LOCAL);
    auto gi = reinterpret_cast<CK_RV (*)(CK_UTF8CHAR_PTR, CK_VERSION_PTR, CK_INTERFACE_PTR_PTR, CK_FLAGS)>(
            m ? dlsym(m, "C_GetInterface") : nullptr);
#endif
    if (!m || !gi) {
        stop("cannot load the module " + module);
    }
    CK_INTERFACE_PTR iface = nullptr;
    CK_VERSION v = {3, 2};
    expect(gi(nullptr, &v, &iface, 0), CKR_OK, "the 3.2 interface");
    g_f = static_cast<CK_FUNCTION_LIST_3_2 *>(iface->pFunctionList);
    expect(g_f->C_Initialize(nullptr), CKR_OK, "C_Initialize");

    CK_ULONG n = 0;
    expect(g_f->C_GetSlotList(CK_TRUE, nullptr, &n), CKR_OK, "count the tokens");
    require(n == 1, "exactly one token is present");
    Opened o;
    expect(g_f->C_GetSlotList(CK_TRUE, &o.slot, &n), CKR_OK, "the slot list");
    CK_TOKEN_INFO ti;
    expect(g_f->C_GetTokenInfo(o.slot, &ti), CKR_OK, "token info");
    require((ti.flags & CKF_TOKEN_INITIALIZED) && (ti.flags & CKF_USER_PIN_INITIALIZED) &&
                    !(ti.flags & CKF_USER_PIN_LOCKED),
            "the device is set up and its PIN is not blocked");
    std::printf("token serial %.16s\n", reinterpret_cast<const char *>(ti.serialNumber));

    expect(g_f->C_OpenSession(o.slot, CKF_SERIAL_SESSION, nullptr, nullptr, &o.h), CKR_OK, "open a session");
    {
        CK_ULONG zero = 0;
        CK_OBJECT_HANDLE junk[2];
        expect(g_f->C_FindObjectsInit(o.h, nullptr, 0), CKR_OK, "a search before the login");
        expect(g_f->C_FindObjects(o.h, junk, 2, &zero), CKR_OK, "its result");
        expect(g_f->C_FindObjectsFinal(o.h), CKR_OK, "end it");
        require(zero == 0, "no object is visible before the login");
    }

    /* the PIN: the first line of the secrets file, only the right one is ever sent */
    Bytes text = read_file(secrets_path);
    size_t len = 0;
    while (len < text.size() && text[len] != '\n' && text[len] != '\r') {
        len++;
    }
    require(len >= 8 && len <= 64, "the first line of the secrets file has a PIN length");
    expect(g_f->C_Login(o.h, CKU_USER, text.data(), len), CKR_OK, "C_Login with the user PIN");
    std::fill(text.begin(), text.end(), 0);
    return o;
}

static void finish(const Opened &o) {
    expect(g_f->C_Logout(o.h), CKR_OK, "C_Logout");
    expect(g_f->C_CloseSession(o.h), CKR_OK, "C_CloseSession");
    expect(g_f->C_Finalize(nullptr), CKR_OK, "C_Finalize");
}

static CK_MECHANISM mech(CK_SIGN_ADDITIONAL_CONTEXT *p) {
    CK_MECHANISM m;
    m.mechanism = CKM_ML_DSA;
    m.pParameter = p;
    m.ulParameterLen = p ? sizeof *p : 0;
    return m;
}

static Bytes sign_with(const Opened &o, CK_OBJECT_HANDLE key, CK_MECHANISM *m, const Bytes &msg,
                       const std::string &what) {
    expect(g_f->C_SignInit(o.h, m, key), CKR_OK, what + ": C_SignInit");
    CK_ULONG len = 0;
    expect(g_f->C_Sign(o.h, const_cast<uint8_t *>(msg.data()), msg.size(), nullptr, &len), CKR_OK,
           what + ": the length of the signature");
    require(len == 4627, what + ": the length is 4627");
    Bytes sig(len);
    expect(g_f->C_Sign(o.h, const_cast<uint8_t *>(msg.data()), msg.size(), sig.data(), &len), CKR_OK,
           what + ": C_Sign");
    require(len == 4627, what + ": the signature has 4627 bytes");
    return sig;
}

static CK_RV verify_with(const Opened &o, CK_OBJECT_HANDLE pub, const Bytes &msg, const Bytes &sig, const Bytes &ctx) {
    CK_SIGN_ADDITIONAL_CONTEXT p = {CKH_HEDGE_PREFERRED, const_cast<uint8_t *>(ctx.data()),
                                    static_cast<CK_ULONG>(ctx.size())};
    CK_MECHANISM m = mech(&p);
    if (g_f->C_VerifyInit(o.h, &m, pub) != CKR_OK) {
        stop("C_VerifyInit");
    }
    return g_f->C_Verify(o.h, const_cast<uint8_t *>(msg.data()), msg.size(), const_cast<uint8_t *>(sig.data()),
                         sig.size());
}

/* The two key objects of slot 31: the value, the unique id and the id, and that the private value stays hidden.
 * Returns the public key. */
static Bytes check_key_objects(Opened &o, CK_OBJECT_HANDLE priv, CK_OBJECT_HANDLE pub) {
    const Bytes value = get_attr(o.h, pub, CKA_VALUE);
    require(value.size() == 2592, "the public key object has 2592 bytes");
    const Bytes unique = get_attr(o.h, pub, CKA_UNIQUE_ID);
    const auto digest = tectrosigner::crypto::sha256(value);
    require(std::string(unique.begin(), unique.end()) == hex(digest.data(), digest.size()),
            "the unique id is the SHA-256 of the public key");
    std::printf("public key SHA-256 %s\n", hex(digest.data(), digest.size()).c_str());
    require(get_attr(o.h, priv, CKA_ID) == Bytes{31} && get_attr(o.h, pub, CKA_ID) == Bytes{31},
            "both objects have the id 31");
    CK_ATTRIBUTE secret = attr(CKA_VALUE, nullptr, 0);
    expect(g_f->C_GetAttributeValue(o.h, priv, &secret, 1), CKR_ATTRIBUTE_SENSITIVE,
           "the value of the private key cannot be read");
    return value;
}

/* Signs four ways with the module and checks the signatures with the module and with the library. */
static void run_sign_mode(Opened &o, CK_OBJECT_HANDLE priv, CK_OBJECT_HANDLE pub, const Bytes &value, const Bytes &msg,
                          const std::string &folder) {
    const Bytes file_key = read_file(folder + "/slot31.pub");
    require(file_key == value, "the public key object is the key that tsigner wrote when it made the key");

    CK_SIGN_ADDITIONAL_CONTEXT det = {CKH_DETERMINISTIC_REQUIRED, nullptr, 0};
    CK_MECHANISM mdet = mech(&det);
    expect(g_f->C_SignInit(o.h, &mdet, priv), CKR_MECHANISM_PARAM_INVALID, "a deterministic signature is refused");

    CK_MECHANISM plain = mech(nullptr);
    const Bytes sig_plain = sign_with(o, priv, &plain, msg, "plain");
    CK_SIGN_ADDITIONAL_CONTEXT zero = {CKH_HEDGE_PREFERRED, nullptr, 0};
    CK_MECHANISM mzero = mech(&zero);
    const Bytes sig_zero = sign_with(o, priv, &mzero, msg, "zero parameter");
    const Bytes sig_plain2 = sign_with(o, priv, &plain, msg, "plain again");
    const Bytes ctx = {'b', 'o', 'a', 'r', 'd', '-', 'c', 't', 'x'};
    CK_SIGN_ADDITIONAL_CONTEXT with_ctx = {CKH_HEDGE_REQUIRED, const_cast<uint8_t *>(ctx.data()),
                                           static_cast<CK_ULONG>(ctx.size())};
    CK_MECHANISM mctx = mech(&with_ctx);
    const Bytes sig_ctx = sign_with(o, priv, &mctx, msg, "with a context, hedge required");

    require(sig_plain != sig_plain2 && sig_plain != sig_zero, "the signatures differ (the device signs hedged)");

    /* the module's own verify, and the library, each way round */
    expect(verify_with(o, pub, msg, sig_plain, {}), CKR_OK, "C_Verify accepts the plain signature");
    expect(verify_with(o, pub, msg, sig_zero, {}), CKR_OK, "C_Verify accepts the signature with a zero parameter");
    expect(verify_with(o, pub, msg, sig_plain2, {}), CKR_OK, "C_Verify accepts the second plain signature");
    expect(verify_with(o, pub, msg, sig_ctx, ctx), CKR_OK, "C_Verify accepts the signature with its context");
    expect(verify_with(o, pub, msg, sig_ctx, {}), CKR_SIGNATURE_INVALID, "C_Verify refuses it without the context");
    expect(verify_with(o, pub, msg, sig_plain, ctx), CKR_SIGNATURE_INVALID,
           "C_Verify refuses a plain signature with a context");
    require(tectrosigner::verify(value, msg, sig_plain) && tectrosigner::verify(value, msg, sig_zero) &&
                    tectrosigner::verify(value, msg, sig_plain2),
            "the library verifies the plain signatures");
    require(tectrosigner::verify(value, msg, sig_ctx, ctx) && !tectrosigner::verify(value, msg, sig_ctx),
            "the library verifies the signature with its context only");

    write_file(folder + "/sig_plain.bin", sig_plain);
    write_file(folder + "/sig_zero.bin", sig_zero);
    write_file(folder + "/sig_plain2.bin", sig_plain2);
    write_file(folder + "/sig_ctx.bin", sig_ctx);
    write_file(folder + "/ctx.bin", ctx);
}

/* Checks the signature that tsigner made. */
static void run_verify_mode(Opened &o, CK_OBJECT_HANDLE pub, const Bytes &msg, const std::string &folder) {
    const Bytes ts_sig = read_file(folder + "/ts_sig.bin");
    require(ts_sig.size() == 4627, "the signature of tsigner has 4627 bytes");
    expect(verify_with(o, pub, msg, ts_sig, {}), CKR_OK, "C_Verify accepts the signature that tsigner made");
    Bytes damaged = ts_sig;
    damaged[200] ^= 1;
    expect(verify_with(o, pub, msg, damaged, {}), CKR_SIGNATURE_INVALID, "C_Verify refuses it with one bit changed");
    Bytes other = msg;
    other[0] ^= 1;
    expect(verify_with(o, pub, other, ts_sig, {}), CKR_SIGNATURE_INVALID, "C_Verify refuses it for another message");
}

int main(int argc, char **argv) {
    if (argc != 5) {
        std::fprintf(stderr, "usage: %s <module> sign|verify <folder> <secrets file>\n", argv[0]);
        return 2;
    }
    const std::string module = argv[1], mode = argv[2], folder = argv[3];
    if (mode != "sign" && mode != "verify") {
        stop("the mode is sign or verify");
    }
    const Bytes msg = read_file(folder + "/msg.bin");

    Opened o = start(module, argv[4]);
    const CK_OBJECT_HANDLE priv = find_slot31(o.h, CKO_PRIVATE_KEY);
    const CK_OBJECT_HANDLE pub = find_slot31(o.h, CKO_PUBLIC_KEY);
    const Bytes value = check_key_objects(o, priv, pub);
    if (mode == "sign") {
        run_sign_mode(o, priv, pub, value, msg, folder);
    } else {
        run_verify_mode(o, pub, msg, folder);
    }
    finish(o);
    std::printf("PASS live test (%s)\n", mode.c_str());
    return 0;
}
