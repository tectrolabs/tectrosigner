/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/* A test of ML-DSA-87 signing through the PKCS#11 interface that works with any module: it only uses the C interface
 * and loads the module like an application does. It is not part of ctest. Its purpose is to run the same checks against
 * a reference implementation (a software token) and against this module, and to leave the keys, messages and
 * signatures in a folder, so that other programs can check them.
 *
 *   pkcs11_conformance_test <module> init <SO PIN file> <user PIN file> [label]
 *       Initialises the first token (C_InitToken, then the user PIN). For a software token that has no keys yet.
 *   pkcs11_conformance_test <module> suite <user PIN file> <folder> [--id N --label TEXT] [--continue]
 *                           [--require-multipart]
 *       The checks. Without --id and --label the module must be able to make keys, and a key pair is made. With them
 *       the keys that exist are used (object id N as one byte, and the label), and nothing is made or changed.
 *       Writes folder/msg.bin, pub.bin, and sig_<name>.bin with ctx_<name>.bin, and folder/signatures.txt.
 *   pkcs11_conformance_test <module> import-verify <user PIN file> <pub file> <msg file> <sig file> ok|invalid
 *                           [ctx file]
 *       Puts a public key into a module that accepts one (a session object) and has the module check a signature.
 *
 * A PIN is the first line of its file. It is never printed. The program stops at the first required check that fails,
 * unless --continue is given. Lines that start with INFO only describe what the module does where the standard leaves
 * room, they never fail. */

#include <algorithm>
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
static bool g_continue = false;
static bool g_require_multipart = false;
static int g_checks = 0, g_failed = 0;

static void say(const char *kind, const std::string &what) {
    std::printf("%s %s\n", kind, what.c_str());
}

static std::string rvs(CK_RV rv) {
    char b[40];
    std::snprintf(b, sizeof b, "0x%lx", static_cast<unsigned long>(rv));
    return b;
}

/* a required check */
static void required(bool ok, const std::string &what) {
    g_checks++;
    if (ok) {
        say("PASS", what);
        return;
    }
    g_failed++;
    say("FAIL", what);
    if (!g_continue) {
        std::printf("STOP at the first failed check\n");
        std::exit(1);
    }
}

static void required_rv(CK_RV got, CK_RV want, const std::string &what) {
    required(got == want, what + (got == want ? "" : " (got " + rvs(got) + ", wanted " + rvs(want) + ")"));
}

static void info(const std::string &what) {
    say("INFO", what);
}

static Bytes read_file(const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        std::printf("STOP cannot read %s\n", path.c_str());
        std::exit(1);
    }
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

static void write_file(const std::string &path, const Bytes &data) {
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!out) {
        std::printf("STOP cannot write %s\n", path.c_str());
        std::exit(1);
    }
}

/* the first line of a PIN file, never printed */
static Bytes read_pin(const std::string &path) {
    Bytes text = read_file(path);
    size_t n = 0;
    while (n < text.size() && text[n] != '\n' && text[n] != '\r') {
        n++;
    }
    if (n == 0) {
        std::printf("STOP the first line of %s is empty\n", path.c_str());
        std::exit(1);
    }
    Bytes pin(text.begin(), text.begin() + static_cast<std::ptrdiff_t>(n));
    std::fill(text.begin(), text.end(), 0);
    return pin;
}

static CK_ATTRIBUTE attr(CK_ATTRIBUTE_TYPE type, const void *value, CK_ULONG len) {
    CK_ATTRIBUTE a;
    a.type = type;
    a.pValue = const_cast<void *>(value);
    a.ulValueLen = len;
    return a;
}

static void load(const std::string &module) {
#ifdef _WIN32
    void *m = reinterpret_cast<void *>(LoadLibraryA(module.c_str()));
    auto gi = reinterpret_cast<CK_RV (*)(CK_UTF8CHAR_PTR, CK_VERSION_PTR, CK_INTERFACE_PTR_PTR, CK_FLAGS)>(
            m ? reinterpret_cast<void *>(GetProcAddress(reinterpret_cast<HMODULE>(m), "C_GetInterface")) : nullptr);
    auto gl = reinterpret_cast<CK_RV (*)(CK_FUNCTION_LIST_PTR_PTR)>(
            m ? reinterpret_cast<void *>(GetProcAddress(reinterpret_cast<HMODULE>(m), "C_GetFunctionList")) : nullptr);
#else
    void *m = dlopen(module.c_str(), RTLD_NOW | RTLD_LOCAL);
    auto gi = reinterpret_cast<CK_RV (*)(CK_UTF8CHAR_PTR, CK_VERSION_PTR, CK_INTERFACE_PTR_PTR, CK_FLAGS)>(
            m ? dlsym(m, "C_GetInterface") : nullptr);
    auto gl = reinterpret_cast<CK_RV (*)(CK_FUNCTION_LIST_PTR_PTR)>(m ? dlsym(m, "C_GetFunctionList") : nullptr);
#endif
    required(m != nullptr, "the module loads");
    required(gl != nullptr, "C_GetFunctionList is exported");
    required(gi != nullptr, "C_GetInterface is exported");
    CK_FUNCTION_LIST_PTR old = nullptr;
    required_rv(gl(&old), CKR_OK, "C_GetFunctionList");
    std::printf("INFO function list of C_GetFunctionList: version %u.%u\n", old->version.major, old->version.minor);
    CK_INTERFACE_PTR iface = nullptr;
    CK_VERSION v = {3, 2};
    required_rv(gi(nullptr, &v, &iface, 0), CKR_OK, "the 3.2 interface");
    g_f = static_cast<CK_FUNCTION_LIST_3_2 *>(iface->pFunctionList);
    required(g_f->version.major == 3 && g_f->version.minor == 2, "its function list is 3.2");
    CK_ULONG n = 0;
    required_rv(g_f->C_GetInterfaceList(nullptr, &n), CKR_OK, "the interface list can be counted");
    std::printf("INFO the module offers %lu interface(s)\n", static_cast<unsigned long>(n));
}

static CK_SLOT_ID first_slot() {
    CK_ULONG n = 0;
    required_rv(g_f->C_GetSlotList(CK_FALSE, nullptr, &n), CKR_OK, "count the slots");
    required(n >= 1, "the module has a slot");
    std::vector<CK_SLOT_ID> ids(n);
    required_rv(g_f->C_GetSlotList(CK_FALSE, ids.data(), &n), CKR_OK, "the slot list");
    return ids[0];
}

static std::string trimmed(const CK_UTF8CHAR *p, size_t n) {
    std::string s(reinterpret_cast<const char *>(p), n);
    while (!s.empty() && s.back() == ' ') {
        s.pop_back();
    }
    return s;
}

/* ---- init ---- */

static int do_init(const std::string &so_file, const std::string &user_file, const std::string &label) {
    required_rv(g_f->C_Initialize(nullptr), CKR_OK, "C_Initialize");
    const CK_SLOT_ID slot = first_slot();
    Bytes so = read_pin(so_file), user = read_pin(user_file);
    CK_UTF8CHAR padded[32];
    std::memset(padded, ' ', sizeof padded);
    std::memcpy(padded, label.data(), std::min<size_t>(32, label.size()));
    required_rv(g_f->C_InitToken(slot, so.data(), so.size(), padded), CKR_OK, "C_InitToken");
    CK_SESSION_HANDLE h = 0;
    required_rv(g_f->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &h), CKR_OK,
                "a read-write session");
    required_rv(g_f->C_Login(h, CKU_SO, so.data(), so.size()), CKR_OK, "the security officer logs in");
    required_rv(g_f->C_InitPIN(h, user.data(), user.size()), CKR_OK, "C_InitPIN sets the user PIN");
    required_rv(g_f->C_Logout(h), CKR_OK, "logout");
    required_rv(g_f->C_CloseSession(h), CKR_OK, "close");
    required_rv(g_f->C_Finalize(nullptr), CKR_OK, "C_Finalize");
    return 0;
}

/* ---- helpers for the suite ---- */

static Bytes get_attr(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE o, CK_ATTRIBUTE_TYPE type, CK_RV *rv_out = nullptr) {
    CK_ATTRIBUTE a = attr(type, nullptr, 0);
    CK_RV rv = g_f->C_GetAttributeValue(h, o, &a, 1);
    Bytes out;
    if (rv == CKR_OK && a.ulValueLen != CK_UNAVAILABLE_INFORMATION) {
        out.resize(a.ulValueLen);
        a.pValue = out.data();
        rv = g_f->C_GetAttributeValue(h, o, &a, 1);
    }
    if (rv_out) {
        *rv_out = rv;
    }
    return out;
}

static CK_ULONG as_ulong(const Bytes &v) {
    CK_ULONG x = 0;
    if (v.size() == sizeof x) {
        std::memcpy(&x, v.data(), sizeof x);
    }
    return x;
}

static std::vector<CK_OBJECT_HANDLE> find(CK_SESSION_HANDLE h, std::vector<CK_ATTRIBUTE> t) {
    std::vector<CK_OBJECT_HANDLE> out;
    required_rv(g_f->C_FindObjectsInit(h, t.empty() ? nullptr : t.data(), t.size()), CKR_OK, "search for objects");
    CK_OBJECT_HANDLE got[64];
    CK_ULONG n = 0;
    required_rv(g_f->C_FindObjects(h, got, 64, &n), CKR_OK, "read the result of the search");
    out.assign(got, got + n);
    required_rv(g_f->C_FindObjectsFinal(h), CKR_OK, "end the search");
    return out;
}

static CK_MECHANISM mech(CK_SIGN_ADDITIONAL_CONTEXT *p) {
    CK_MECHANISM m;
    m.mechanism = CKM_ML_DSA;
    m.pParameter = p;
    m.ulParameterLen = p ? sizeof *p : 0;
    return m;
}

static CK_RV verify_in_module(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE pub, const Bytes &msg, const Bytes &sig,
                              const Bytes &ctx) {
    CK_SIGN_ADDITIONAL_CONTEXT p = {CKH_HEDGE_PREFERRED, const_cast<uint8_t *>(ctx.empty() ? nullptr : ctx.data()),
                                    static_cast<CK_ULONG>(ctx.size())};
    CK_MECHANISM m = mech(&p);
    CK_RV rv = g_f->C_VerifyInit(h, &m, pub);
    if (rv != CKR_OK) {
        return rv;
    }
    return g_f->C_Verify(h, const_cast<uint8_t *>(msg.data()), msg.size(), const_cast<uint8_t *>(sig.data()),
                         sig.size());
}

struct Variant {
    std::string name;
    bool use_param;
    CK_HEDGE_TYPE hedge;
    Bytes context;
    bool must_work;
};

/* ---- the suite ---- */

/* What the suite works on: the session, the two key objects and the data that is signed. */
struct Suite {
    CK_SESSION_HANDLE h = 0;
    CK_OBJECT_HANDLE priv = 0, pub = 0;
    bool generated = false;
    Bytes pk;
    Bytes msg;
    std::string folder;
    Bytes ctx_abc = {'a', 'b', 'c'};
    Bytes ctx_255 = Bytes(255, 'k');
};

/* The information of the module and the token. Returns the slot. */
static CK_SLOT_ID check_token() {
    CK_INFO ci;
    required_rv(g_f->C_GetInfo(&ci), CKR_OK, "C_GetInfo");
    std::printf("INFO cryptoki %u.%u, manufacturer '%s', library '%s' %u.%u\n", ci.cryptokiVersion.major,
                ci.cryptokiVersion.minor, trimmed(ci.manufacturerID, 32).c_str(),
                trimmed(ci.libraryDescription, 32).c_str(), ci.libraryVersion.major, ci.libraryVersion.minor);
    required(ci.cryptokiVersion.major >= 3, "the module is PKCS#11 3.0 or later");

    const CK_SLOT_ID slot = first_slot();
    CK_TOKEN_INFO ti;
    required_rv(g_f->C_GetTokenInfo(slot, &ti), CKR_OK, "C_GetTokenInfo");
    std::printf("INFO token '%s' model '%s' flags 0x%lx\n", trimmed(ti.label, 32).c_str(),
                trimmed(ti.model, 16).c_str(), static_cast<unsigned long>(ti.flags));
    required((ti.flags & CKF_TOKEN_INITIALIZED) != 0, "the token is initialised");
    required((ti.flags & CKF_LOGIN_REQUIRED) != 0, "the token requires a login");
    required((ti.flags & CKF_USER_PIN_INITIALIZED) != 0 && !(ti.flags & CKF_USER_PIN_LOCKED),
             "the user PIN is set and not blocked");
    std::printf("INFO pin length %lu..%lu, rng %s\n", static_cast<unsigned long>(ti.ulMinPinLen),
                static_cast<unsigned long>(ti.ulMaxPinLen), (ti.flags & CKF_RNG) ? "yes" : "no");
    return slot;
}

/* The mechanisms. Returns true when the module can make a key pair. */
static bool check_mechanisms(CK_SLOT_ID slot) {
    /* the mechanisms */
    CK_ULONG nm = 0;
    required_rv(g_f->C_GetMechanismList(slot, nullptr, &nm), CKR_OK, "count the mechanisms");
    std::vector<CK_MECHANISM_TYPE> mechs(nm);
    required_rv(g_f->C_GetMechanismList(slot, mechs.data(), &nm), CKR_OK, "the mechanism list");
    auto has = [&](CK_MECHANISM_TYPE t) {
        return std::find(mechs.begin(), mechs.begin() + static_cast<std::ptrdiff_t>(nm), t) !=
               mechs.begin() + static_cast<std::ptrdiff_t>(nm);
    };
    required(has(CKM_ML_DSA), "CKM_ML_DSA is offered");
    CK_MECHANISM_INFO mi;
    required_rv(g_f->C_GetMechanismInfo(slot, CKM_ML_DSA, &mi), CKR_OK, "mechanism info of CKM_ML_DSA");
    required((mi.flags & CKF_SIGN) && (mi.flags & CKF_VERIFY), "CKM_ML_DSA signs and verifies");
    std::printf("INFO CKM_ML_DSA key sizes %lu..%lu, flags 0x%lx\n", static_cast<unsigned long>(mi.ulMinKeySize),
                static_cast<unsigned long>(mi.ulMaxKeySize), static_cast<unsigned long>(mi.flags));
    const bool can_generate = has(CKM_ML_DSA_KEY_PAIR_GEN);
    std::printf(
            "INFO key pair generation: %s, pre-hash CKM_HASH_ML_DSA: %s, CKM_HASH_ML_DSA_SHA512: %s, "
            "mechanisms in all: %lu\n",
            can_generate ? "yes" : "no", has(CKM_HASH_ML_DSA) ? "yes" : "no",
            has(CKM_HASH_ML_DSA_SHA512) ? "yes" : "no", static_cast<unsigned long>(nm));
    return can_generate;
}

/* A session, and the login of the user. */
static CK_SESSION_HANDLE open_and_login(CK_SLOT_ID slot, const std::string &pin_file) {
    /* a session, a login */
    CK_SESSION_HANDLE h = 0;
    CK_RV rv = g_f->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &h);
    if (rv == CKR_OK) {
        info("a read-write session is possible");
    } else {
        info("a read-write session is refused with " + rvs(rv) + ", a read-only session is used");
        required_rv(g_f->C_OpenSession(slot, CKF_SERIAL_SESSION, nullptr, nullptr, &h), CKR_OK, "a read-only session");
    }
    Bytes pin = read_pin(pin_file);
    required_rv(g_f->C_Login(h, CKU_USER, pin.data(), pin.size()), CKR_OK, "the user logs in");
    std::fill(pin.begin(), pin.end(), 0);
    return h;
}

/* The keys: a new pair, or the ones that the token has. */
static void find_or_make_keys(Suite &s, bool can_generate, bool have_id, uint8_t id, const std::string &label) {
    const CK_SESSION_HANDLE h = s.h;
    /* the keys */
    const CK_OBJECT_CLASS c_priv = CKO_PRIVATE_KEY, c_pub = CKO_PUBLIC_KEY;
    CK_OBJECT_HANDLE &priv = s.priv, &pub = s.pub;
    bool &generated = s.generated;
    if (!have_id && !label.size()) {
        required(can_generate, "the module can make a key pair (otherwise give --id and --label)");
        const CK_ULONG set = CKP_ML_DSA_87;
        const CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
        const uint8_t kid = 1;
        CK_ATTRIBUTE pt[5] = {attr(CKA_PARAMETER_SET, &set, sizeof set), attr(CKA_VERIFY, &yes, 1),
                              attr(CKA_TOKEN, &no, 1), attr(CKA_LABEL, "conf-test", 9), attr(CKA_ID, &kid, 1)};
        CK_ATTRIBUTE st[7] = {attr(CKA_SIGN, &yes, 1),       attr(CKA_TOKEN, &no, 1),
                              attr(CKA_PRIVATE, &yes, 1),    attr(CKA_SENSITIVE, &yes, 1),
                              attr(CKA_EXTRACTABLE, &no, 1), attr(CKA_LABEL, "conf-test", 9),
                              attr(CKA_ID, &kid, 1)};
        CK_MECHANISM gen = {CKM_ML_DSA_KEY_PAIR_GEN, nullptr, 0};
        required_rv(g_f->C_GenerateKeyPair(h, &gen, pt, 5, st, 7, &pub, &priv), CKR_OK,
                    "C_GenerateKeyPair for ML-DSA-87");
        generated = true;
    } else {
        required(have_id && !label.empty(), "--id and --label are given together");
        std::vector<CK_ATTRIBUTE> tp = {attr(CKA_CLASS, &c_priv, sizeof c_priv), attr(CKA_ID, &id, 1),
                                        attr(CKA_LABEL, label.data(), label.size())};
        std::vector<CK_ATTRIBUTE> tq = {attr(CKA_CLASS, &c_pub, sizeof c_pub), attr(CKA_ID, &id, 1),
                                        attr(CKA_LABEL, label.data(), label.size())};
        std::vector<CK_OBJECT_HANDLE> a = find(h, tp), b = find(h, tq);
        required(a.size() == 1 && b.size() == 1,
                 "exactly one private and one public key object with that id and label");
        priv = a[0];
        pub = b[0];
    }
}

/* The attributes of the two key objects. Keeps the public key in the suite. */
static void check_attributes(Suite &s) {
    const CK_SESSION_HANDLE h = s.h;
    const CK_OBJECT_HANDLE priv = s.priv, pub = s.pub;
    /* the attributes of the two objects */
    required(as_ulong(get_attr(h, priv, CKA_CLASS)) == CKO_PRIVATE_KEY, "private key: class");
    required(as_ulong(get_attr(h, pub, CKA_CLASS)) == CKO_PUBLIC_KEY, "public key: class");
    required(as_ulong(get_attr(h, priv, CKA_KEY_TYPE)) == CKK_ML_DSA &&
                     as_ulong(get_attr(h, pub, CKA_KEY_TYPE)) == CKK_ML_DSA,
             "both are ML-DSA keys");
    required(as_ulong(get_attr(h, priv, CKA_PARAMETER_SET)) == CKP_ML_DSA_87 &&
                     as_ulong(get_attr(h, pub, CKA_PARAMETER_SET)) == CKP_ML_DSA_87,
             "both are ML-DSA-87");
    CK_RV arv = CKR_OK;
    s.pk = get_attr(h, pub, CKA_VALUE, &arv);
    const Bytes &pk = s.pk;
    required(arv == CKR_OK && pk.size() == 2592, "the public key object has its 2592 byte value");
    get_attr(h, priv, CKA_VALUE, &arv);
    required(arv == CKR_ATTRIBUTE_SENSITIVE, "the value of the private key cannot be read (CKR_ATTRIBUTE_SENSITIVE)");
    required(get_attr(h, priv, CKA_SIGN) == Bytes{CK_TRUE}, "the private key signs");
    required(get_attr(h, pub, CKA_VERIFY) == Bytes{CK_TRUE}, "the public key verifies");
    required(get_attr(h, priv, CKA_PRIVATE) == Bytes{CK_TRUE}, "the private key is private");
    required(get_attr(h, priv, CKA_EXTRACTABLE) == Bytes{CK_FALSE}, "the private key is not extractable");
    required(get_attr(h, priv, CKA_ID) == get_attr(h, pub, CKA_ID), "the two keys have the same id");
    required(get_attr(h, priv, CKA_LABEL) == get_attr(h, pub, CKA_LABEL), "the two keys have the same label");
    Bytes spki = get_attr(h, pub, CKA_PUBLIC_KEY_INFO, &arv);
    if (arv == CKR_OK) {
        required(spki.size() == 2614 && std::equal(spki.end() - 2592, spki.end(), pk.begin()),
                 "CKA_PUBLIC_KEY_INFO holds the public key in a 2614 byte DER structure");
    } else {
        info("CKA_PUBLIC_KEY_INFO of the public key: " + rvs(arv));
    }
    Bytes uid = get_attr(h, pub, CKA_UNIQUE_ID, &arv);
    {
        static const char *d = "0123456789abcdef";
        const auto digest = tectrosigner::crypto::sha256(pk);
        std::string want;
        for (uint8_t c : digest) {
            want.push_back(d[c >> 4]);
            want.push_back(d[c & 15]);
        }
        std::printf("INFO CKA_UNIQUE_ID: %s\n", arv != CKR_OK ? rvs(arv).c_str()
                                                              : (std::string(uid.begin(), uid.end()) == want
                                                                         ? "the SHA-256 of the public key as hex"
                                                                         : "present, another value"));
    }
}

/* The message that is signed, and the files for other programs. */
static void write_material(Suite &s) {
    Bytes &msg = s.msg;
    msg.assign(3000, 0);
    for (size_t i = 0; i < msg.size(); i++) {
        msg[i] = static_cast<uint8_t>(i * 29 + 5);
    }
    write_file(s.folder + "/msg.bin", msg);
    write_file(s.folder + "/pub.bin", s.pk);
}

/* One way to sign: the call, the length, the signature and its checks, by OpenSSL and by the module. */
/* The signature of one variant is checked by the library (OpenSSL) and by the module, with the right context, with
 * another one, for another message and damaged. */
static void check_signature_of_variant(const Suite &s, const Variant &v, const Bytes &sig) {
    const CK_SESSION_HANDLE h = s.h;
    const CK_OBJECT_HANDLE pub = s.pub;
    const Bytes &pk = s.pk, &msg = s.msg;
    /* checked by the library (OpenSSL), independent of the module */
    required(tectrosigner::verify(pk, msg, sig, v.context),
             "sign " + v.name + ": the signature verifies with OpenSSL and the right context");
    if (!v.context.empty()) {
        required(!tectrosigner::verify(pk, msg, sig), "sign " + v.name + ": and not without the context");
    } else {
        required(!tectrosigner::verify(pk, msg, sig, Bytes{'x'}), "sign " + v.name + ": and not with another context");
    }
    /* checked by the module */
    required_rv(verify_in_module(h, pub, msg, sig, v.context), CKR_OK,
                "sign " + v.name + ": C_Verify of the module accepts it");
    required_rv(verify_in_module(h, pub, msg, sig, v.context.empty() ? Bytes{'x'} : Bytes()), CKR_SIGNATURE_INVALID,
                "sign " + v.name + ": C_Verify refuses it with another context");
    Bytes other = msg;
    other[0] ^= 1;
    required_rv(verify_in_module(h, pub, other, sig, v.context), CKR_SIGNATURE_INVALID,
                "sign " + v.name + ": C_Verify refuses another message");
    Bytes damaged = sig;
    damaged[300] ^= 1;
    required_rv(verify_in_module(h, pub, msg, damaged, v.context), CKR_SIGNATURE_INVALID,
                "sign " + v.name + ": C_Verify refuses a damaged signature");
}

static void check_variant(Suite &s, const Variant &v, Bytes &first_plain, std::string &index) {
    const CK_SESSION_HANDLE h = s.h;
    const CK_OBJECT_HANDLE priv = s.priv, pub = s.pub;
    const Bytes &pk = s.pk, &msg = s.msg;
    const std::string &folder = s.folder;
    CK_RV rv = CKR_OK;
    CK_SIGN_ADDITIONAL_CONTEXT p = {v.hedge, const_cast<uint8_t *>(v.context.empty() ? nullptr : v.context.data()),
                                    static_cast<CK_ULONG>(v.context.size())};
    CK_MECHANISM m = mech(v.use_param ? &p : nullptr);
    rv = g_f->C_SignInit(h, &m, priv);
    if (rv != CKR_OK) {
        if (v.must_work) {
            required_rv(rv, CKR_OK, "sign " + v.name + ": C_SignInit");
        }
        info("sign " + v.name + ": C_SignInit gives " + rvs(rv));
        return;
    }
    CK_ULONG len = 0;
    required_rv(g_f->C_Sign(h, const_cast<uint8_t *>(msg.data()), msg.size(), nullptr, &len), CKR_OK,
                "sign " + v.name + ": the length of the signature");
    required(len == 4627, "sign " + v.name + ": the length is 4627");
    if (v.name == "plain") {
        Bytes tiny(10);
        CK_ULONG tl = tiny.size();
        const CK_RV small = g_f->C_Sign(h, const_cast<uint8_t *>(msg.data()), msg.size(), tiny.data(), &tl);
        std::printf("INFO a buffer that is too small gives %s and says %lu\n", rvs(small).c_str(),
                    static_cast<unsigned long>(tl));
    }
    Bytes sig(len);
    rv = g_f->C_Sign(h, const_cast<uint8_t *>(msg.data()), msg.size(), sig.data(), &len);
    if (rv != CKR_OK) {
        if (v.must_work) {
            required_rv(rv, CKR_OK, "sign " + v.name + ": C_Sign");
        }
        info("sign " + v.name + ": C_Sign gives " + rvs(rv));
        return;
    }
    sig.resize(len);
    required(sig.size() == 4627, "sign " + v.name + ": 4627 bytes");
    check_signature_of_variant(s, v, sig);
    write_file(folder + "/sig_" + v.name + ".bin", sig);
    if (!v.context.empty()) {
        write_file(folder + "/ctx_" + v.name + ".bin", v.context);
    }
    index += v.name + (v.context.empty() ? " -" : " ctx_" + v.name + ".bin") + "\n";
    if (v.name == "plain") {
        first_plain = sig;
    }
    if (v.name == "zero") {
        required(sig != first_plain,
                 "the plain and the zero signature differ (a hedged signature is different each time)");
    }
}

/* Signs the message in every variant of the mechanism and checks the signatures. */
static void check_signatures(Suite &s) {
    std::string index;
    const std::vector<Variant> variants = {
            {"plain", false, CKH_HEDGE_PREFERRED, {}, true},
            {"zero", true, CKH_HEDGE_PREFERRED, {}, true},
            {"hedge_required", true, CKH_HEDGE_REQUIRED, {}, true},
            {"ctx_abc", true, CKH_HEDGE_PREFERRED, s.ctx_abc, true},
            {"ctx_255", true, CKH_HEDGE_PREFERRED, s.ctx_255, true},
            {"ctx_abc_hedge_required", true, CKH_HEDGE_REQUIRED, s.ctx_abc, true},
            {"deterministic", true, CKH_DETERMINISTIC_REQUIRED, {}, false},
    };
    Bytes first_plain;
    for (const Variant &v : variants) {
        check_variant(s, v, first_plain, index);
    }
    write_file(s.folder + "/signatures.txt", Bytes(index.begin(), index.end()));
}

/* The same message in parts of 1000 bytes, with and without a context. */
static void check_multipart(Suite &s) {
    const CK_SESSION_HANDLE h = s.h;
    const CK_OBJECT_HANDLE priv = s.priv, pub = s.pub;
    const Bytes &pk = s.pk, &msg = s.msg;
    const Bytes &ctx_abc = s.ctx_abc;
    const std::string &folder = s.folder;
    for (const Bytes &c : {Bytes(), ctx_abc}) {
        const std::string name = std::string("multi part ") + (c.empty() ? "without a context" : "with a context");
        CK_SIGN_ADDITIONAL_CONTEXT p = {CKH_HEDGE_PREFERRED, const_cast<uint8_t *>(c.empty() ? nullptr : c.data()),
                                        static_cast<CK_ULONG>(c.size())};
        CK_MECHANISM m = mech(&p);
        required_rv(g_f->C_SignInit(h, &m, priv), CKR_OK, name + ": C_SignInit");
        CK_RV up = CKR_OK;
        for (size_t at = 0; at < msg.size() && up == CKR_OK; at += 1000) {
            up = g_f->C_SignUpdate(h, const_cast<uint8_t *>(msg.data()) + at, std::min<size_t>(1000, msg.size() - at));
        }
        if (up != CKR_OK) {
            if (g_require_multipart) {
                required_rv(up, CKR_OK, name + ": C_SignUpdate");
            }
            info(name + ": C_SignUpdate gives " + rvs(up) + ", the module takes single part calls only");
            g_f->C_SessionCancel(h, CKF_SIGN);
            continue;
        }
        Bytes sig(4627);
        CK_ULONG len = sig.size();
        required_rv(g_f->C_SignFinal(h, sig.data(), &len), CKR_OK, name + ": C_SignFinal");
        required(len == 4627 && tectrosigner::verify(pk, msg, sig, c),
                 name + ": the signature verifies with OpenSSL for the whole message");
        CK_MECHANISM vm = mech(&p);
        required_rv(g_f->C_VerifyInit(h, &vm, pub), CKR_OK, name + ": C_VerifyInit");
        CK_RV vr = CKR_OK;
        for (size_t at = 0; at < msg.size() && vr == CKR_OK; at += 1000) {
            vr = g_f->C_VerifyUpdate(h, const_cast<uint8_t *>(msg.data()) + at,
                                     std::min<size_t>(1000, msg.size() - at));
        }
        required_rv(vr, CKR_OK, name + ": C_VerifyUpdate");
        required_rv(g_f->C_VerifyFinal(h, sig.data(), sig.size()), CKR_OK,
                    name + ": C_VerifyFinal accepts the signature");
        write_file(folder + "/sig_" + std::string(c.empty() ? "multipart" : "multipart_ctx") + ".bin", sig);
    }
}

/* Calls that are refused, and calls where the standard leaves room. */
static void check_odd_cases(Suite &s) {
    const CK_SESSION_HANDLE h = s.h;
    const CK_OBJECT_HANDLE priv = s.priv, pub = s.pub;
    const Bytes &msg = s.msg;
    const Bytes &ctx_255 = s.ctx_255;
    const uint8_t anything = 0;
    CK_RV rv = CKR_OK;
    {
        CK_SIGN_ADDITIONAL_CONTEXT p = {CKH_HEDGE_PREFERRED, const_cast<uint8_t *>(ctx_255.data()), 256};
        CK_MECHANISM m = mech(&p);
        rv = g_f->C_SignInit(h, &m, priv);
        required(rv != CKR_OK, "a context of 256 bytes is refused (" + rvs(rv) + ")");
        if (rv == CKR_OK) {
            g_f->C_SessionCancel(h, CKF_SIGN);
        }
        CK_MECHANISM wrong = {CKM_RSA_PKCS, nullptr, 0};
        rv = g_f->C_SignInit(h, &wrong, priv);
        required(rv == CKR_MECHANISM_INVALID || rv == CKR_KEY_TYPE_INCONSISTENT,
                 "another mechanism is refused (" + rvs(rv) + ")");
        CK_MECHANISM plain = mech(nullptr);
        rv = g_f->C_SignInit(h, &plain, pub);
        required(rv == CKR_KEY_TYPE_INCONSISTENT || rv == CKR_KEY_HANDLE_INVALID,
                 "a public key does not sign (" + rvs(rv) + ")");
        required_rv(g_f->C_SignInit(h, &plain, priv), CKR_OK, "C_SignInit");
        rv = g_f->C_SignInit(h, &plain, priv);
        std::printf("INFO a second C_SignInit while one is active gives %s\n", rvs(rv).c_str());
        g_f->C_SessionCancel(h, CKF_SIGN);
        CK_SIGN_ADDITIONAL_CONTEXT empty_ptr = {CKH_HEDGE_PREFERRED, const_cast<uint8_t *>(&anything), 0};
        CK_MECHANISM me = mech(&empty_ptr);
        std::printf("INFO an empty context with a pointer gives %s\n", rvs(g_f->C_SignInit(h, &me, priv)).c_str());
        g_f->C_SessionCancel(h, CKF_SIGN);
        CK_SIGN_ADDITIONAL_CONTEXT bad_ctx = {CKH_HEDGE_PREFERRED, nullptr, 3};
        CK_MECHANISM mb = mech(&bad_ctx);
        std::printf("INFO a context length of 3 with no context gives %s\n",
                    rvs(g_f->C_SignInit(h, &mb, priv)).c_str());
        g_f->C_SessionCancel(h, CKF_SIGN);
        CK_MECHANISM hashed = {CKM_HASH_ML_DSA, nullptr, 0};
        std::printf("INFO the pre-hash mechanism CKM_HASH_ML_DSA gives %s\n",
                    rvs(g_f->C_SignInit(h, &hashed, priv)).c_str());
        g_f->C_SessionCancel(h, CKF_SIGN);
        std::printf("INFO C_SignUpdate without anything active gives %s\n",
                    rvs(g_f->C_SignUpdate(h, const_cast<uint8_t *>(msg.data()), 3)).c_str());
    }
}

static int do_suite(const std::string &pin_file, const std::string &folder, bool have_id, uint8_t id,
                    const std::string &label) {
    required_rv(g_f->C_Initialize(nullptr), CKR_OK, "C_Initialize");
    const CK_SLOT_ID slot = check_token();
    const bool can_generate = check_mechanisms(slot);
    Suite s;
    s.folder = folder;
    s.h = open_and_login(slot, pin_file);
    find_or_make_keys(s, can_generate, have_id, id, label);
    check_attributes(s);
    write_material(s);
    check_signatures(s);
    check_multipart(s);
    check_odd_cases(s);
    required_rv(g_f->C_Logout(s.h), CKR_OK, "logout");
    required_rv(g_f->C_CloseSession(s.h), CKR_OK, "close the session");
    required_rv(g_f->C_Finalize(nullptr), CKR_OK, "C_Finalize");
    std::printf("%s conformance suite%s (%d required checks, %d failed)\n", g_failed ? "FAIL" : "PASS",
                s.generated ? " with a generated key pair" : " with the keys of the token", g_checks, g_failed);
    return g_failed ? 1 : 0;
}

/* ---- import-verify ---- */

static int do_import_verify(const std::string &pin_file, const std::string &pub_file, const std::string &msg_file,
                            const std::string &sig_file, bool expect_ok, const std::string &ctx_file) {
    required_rv(g_f->C_Initialize(nullptr), CKR_OK, "C_Initialize");
    const CK_SLOT_ID slot = first_slot();
    CK_SESSION_HANDLE h = 0;
    CK_RV rv = g_f->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &h);
    if (rv != CKR_OK) {
        required_rv(g_f->C_OpenSession(slot, CKF_SERIAL_SESSION, nullptr, nullptr, &h), CKR_OK, "a session");
    }
    Bytes pin = read_pin(pin_file);
    required_rv(g_f->C_Login(h, CKU_USER, pin.data(), pin.size()), CKR_OK, "the user logs in");
    std::fill(pin.begin(), pin.end(), 0);
    const Bytes pk = read_file(pub_file), msg = read_file(msg_file), sig = read_file(sig_file);
    const Bytes ctx = ctx_file.empty() ? Bytes() : read_file(ctx_file);
    required(pk.size() == 2592, "the public key file has 2592 bytes");
    const CK_OBJECT_CLASS cls = CKO_PUBLIC_KEY;
    const CK_KEY_TYPE kt = CKK_ML_DSA;
    const CK_ULONG set = CKP_ML_DSA_87;
    const CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
    CK_ATTRIBUTE t[6] = {attr(CKA_CLASS, &cls, sizeof cls),
                         attr(CKA_KEY_TYPE, &kt, sizeof kt),
                         attr(CKA_PARAMETER_SET, &set, sizeof set),
                         attr(CKA_VALUE, pk.data(), pk.size()),
                         attr(CKA_VERIFY, &yes, 1),
                         attr(CKA_TOKEN, &no, 1)};
    CK_OBJECT_HANDLE key = 0;
    required_rv(g_f->C_CreateObject(h, t, 6, &key), CKR_OK,
                "the public key is put into the module as a session object");
    rv = verify_in_module(h, key, msg, sig, ctx);
    required_rv(
            rv, expect_ok ? CKR_OK : CKR_SIGNATURE_INVALID,
            std::string("the module ") + (expect_ok ? "accepts" : "refuses") + " the signature of the other program");
    g_f->C_DestroyObject(h, key);
    g_f->C_Logout(h);
    g_f->C_CloseSession(h);
    g_f->C_Finalize(nullptr);
    std::printf("%s import-verify (%d required checks, %d failed)\n", g_failed ? "FAIL" : "PASS", g_checks, g_failed);
    return g_failed ? 1 : 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: %s <module> init|suite|import-verify ...\n", argv[0]);
        return 2;
    }
    std::vector<std::string> a(argv + 1, argv + argc);
    bool have_id = false;
    uint8_t id = 0;
    std::string label;
    std::vector<std::string> rest;
    for (size_t i = 2; i < a.size(); i++) {
        if (a[i] == "--continue") {
            g_continue = true;
        } else if (a[i] == "--require-multipart") {
            g_require_multipart = true;
        } else if (a[i] == "--id" && i + 1 < a.size()) {
            have_id = true;
            id = static_cast<uint8_t>(std::atoi(a[++i].c_str()));
        } else if (a[i] == "--label" && i + 1 < a.size()) {
            label = a[++i];
        } else {
            rest.push_back(a[i]);
        }
    }
    load(a[0]);
    if (a[1] == "init" && rest.size() >= 2) {
        return do_init(rest[0], rest[1], rest.size() > 2 ? rest[2] : "token");
    }
    if (a[1] == "suite" && rest.size() == 2) {
        return do_suite(rest[0], rest[1], have_id, id, label);
    }
    if (a[1] == "import-verify" && rest.size() >= 5) {
        return do_import_verify(rest[0], rest[1], rest[2], rest[3], rest[4] == "ok", rest.size() > 5 ? rest[5] : "");
    }
    std::fprintf(stderr, "wrong arguments, see the top of the source\n");
    return 2;
}
