/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/* Tests of the key objects, signing and verifying of the PKCS#11 module, with fake devices that hold real ML-DSA-87
 * keys. A signature of the module is checked with the library and with OpenSSL, and a signature that OpenSSL makes
 * on its own (with its own way of putting in the context string) is checked with the module. */

#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/x509.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

#include "rig.h"
#include "crypto/crypto.h"
#include "tectrosigner/verify.h"

using tectrosigner::crypto::sha256;

/* ---- helpers ---- */

/* A key in a slot of the fake device. The key stays in the test as well, for the independent checks. */
static std::shared_ptr<EVP_PKEY> add_key(Unit &u, int slot, const std::string &label, uint64_t created) {
    std::shared_ptr<EVP_PKEY> key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87"), EVP_PKEY_free);
    FakeDevice::Slot &s = u.fake.slots[slot];
    s.state = 1;
    s.locked = true;
    s.label = label;
    s.created = created;
    s.key = key;
    s.pk = raw_public(key.get());
    return key;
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

static Bytes der_public_key_info(EVP_PKEY *key) {
    unsigned char *der = nullptr;
    const int n = i2d_PUBKEY(key, &der);
    Bytes out(der, der + n);
    OPENSSL_free(der);
    return out;
}

/* A signature that OpenSSL makes on its own: pure ML-DSA-87 over the message with a context string. */
static Bytes openssl_sign(EVP_PKEY *key, const Bytes &msg, const Bytes &context) {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> c(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    static const uint8_t none = 0;
    OSSL_PARAM p[2] = {
            OSSL_PARAM_construct_octet_string(
                    "context-string", const_cast<uint8_t *>(context.empty() ? &none : context.data()), context.size()),
            OSSL_PARAM_construct_end()};
    EVP_DigestSignInit_ex(c.get(), nullptr, nullptr, nullptr, nullptr, key, p);
    size_t n = 0;
    EVP_DigestSign(c.get(), nullptr, &n, msg.data(), msg.size());
    Bytes sig(n);
    EVP_DigestSign(c.get(), sig.data(), &n, msg.data(), msg.size());
    sig.resize(n);
    return sig;
}

static CK_ATTRIBUTE attr(CK_ATTRIBUTE_TYPE type, const void *value, CK_ULONG len) {
    CK_ATTRIBUTE a;
    a.type = type;
    a.pValue = const_cast<void *>(value);
    a.ulValueLen = len;
    return a;
}

static std::vector<CK_OBJECT_HANDLE> find(Rig &r, CK_SESSION_HANDLE h, std::vector<CK_ATTRIBUTE> tmpl,
                                          CK_RV *rv = nullptr) {
    CK_RV x = r.f->C_FindObjectsInit(h, tmpl.empty() ? nullptr : tmpl.data(), tmpl.size());
    std::vector<CK_OBJECT_HANDLE> out;
    if (x == CKR_OK) {
        CK_OBJECT_HANDLE got[64];
        CK_ULONG n = 0;
        x = r.f->C_FindObjects(h, got, 64, &n);
        out.assign(got, got + n);
        r.f->C_FindObjectsFinal(h);
    }
    if (rv) {
        *rv = x;
    }
    return out;
}

static std::vector<CK_OBJECT_HANDLE> find_class(Rig &r, CK_SESSION_HANDLE h, CK_OBJECT_CLASS cls,
                                                const std::string &label) {
    std::vector<CK_ATTRIBUTE> t = {attr(CKA_CLASS, &cls, sizeof cls)};
    if (!label.empty()) {
        t.push_back(attr(CKA_LABEL, label.data(), label.size()));
    }
    return find(r, h, t);
}

static CK_OBJECT_HANDLE one(const std::vector<CK_OBJECT_HANDLE> &v) {
    return v.size() == 1 ? v[0] : 0;
}

/* The value of one attribute, empty and ok=false if the call did not work. */
static Bytes get_attr(Rig &r, CK_SESSION_HANDLE h, CK_OBJECT_HANDLE o, CK_ATTRIBUTE_TYPE type, CK_RV *rv = nullptr) {
    CK_ATTRIBUTE a = attr(type, nullptr, 0);
    CK_RV x = r.f->C_GetAttributeValue(h, o, &a, 1);
    Bytes out;
    if (x == CKR_OK) {
        out.resize(a.ulValueLen);
        a.pValue = out.data();
        x = r.f->C_GetAttributeValue(h, o, &a, 1);
    }
    if (rv) {
        *rv = x;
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

static CK_MECHANISM mech(CK_SIGN_ADDITIONAL_CONTEXT *p) {
    CK_MECHANISM m;
    m.mechanism = CKM_ML_DSA;
    m.pParameter = p;
    m.ulParameterLen = p ? sizeof *p : 0;
    return m;
}

/* A set up rig: one device with keys in slot 3 and slot 12, a session that is logged in. */
struct Fixture {
    Fixture() : rig(1) {
        unit = rig.world.units[0].get();
        key3 = add_key(*unit, 3, "release key", 1700000000);
        key12 = add_key(*unit, 12, "test", 1700000500);
        unit->fake.slots[20].state = 2; /* a damaged slot shows nothing */
        id = rig.slot_of(*unit);
        h = rig.open(id);
    }

    ~Fixture() { rig.f->C_CloseAllSessions(id); }

    void login() { check_rv(rig.login(h, kUser), CKR_OK, "login"); }

    Rig rig;
    Unit *unit = nullptr;
    std::shared_ptr<EVP_PKEY> key3, key12;
    CK_SLOT_ID id = 0;
    CK_SESSION_HANDLE h = 0;
};

/* ---- the tests ---- */

static void test_nothing_before_login() {
    Fixture x;
    Rig &r = x.rig;
    CK_RV rv;
    std::vector<CK_OBJECT_HANDLE> all = find(r, x.h, {}, &rv);
    check_rv(rv, CKR_OK, "a search before the login works");
    check(all.empty(), "but it finds no object, the device gives out its keys only after a login");
    const int frames = x.unit->fake.frames_opened;
    find(r, x.h, {});
    check(x.unit->fake.frames_opened == frames, "and it asks the device nothing");
    check_rv(r.f->C_GetAttributeValue(x.h, (1ul << 16) | (3 << 1) | 1, nullptr, 0), CKR_OBJECT_HANDLE_INVALID,
             "a handle is not valid before the login");
}

static void test_key_attributes(Fixture &x, CK_OBJECT_HANDLE priv3, CK_OBJECT_HANDLE pub3) {
    Rig &r = x.rig;
    const Bytes pk = x.unit->fake.slots[3].pk;
    const std::string uid = hex(sha256(pk).data(), 32);
    for (CK_OBJECT_HANDLE o : {priv3, pub3}) {
        const bool is_priv = o == priv3;
        const std::string w = is_priv ? "private: " : "public: ";
        check(as_ulong(get_attr(r, x.h, o, CKA_CLASS)) == (is_priv ? CKO_PRIVATE_KEY : CKO_PUBLIC_KEY), w + "class");
        check(as_ulong(get_attr(r, x.h, o, CKA_KEY_TYPE)) == CKK_ML_DSA, w + "key type");
        check(as_ulong(get_attr(r, x.h, o, CKA_PARAMETER_SET)) == CKP_ML_DSA_87, w + "parameter set");
        check(get_attr(r, x.h, o, CKA_TOKEN) == Bytes{CK_TRUE}, w + "token object");
        check(get_attr(r, x.h, o, CKA_PRIVATE) == Bytes{static_cast<uint8_t>(is_priv)}, w + "private flag");
        check(get_attr(r, x.h, o, CKA_MODIFIABLE) == Bytes{CK_FALSE}, w + "not modifiable");
        check(get_attr(r, x.h, o, CKA_COPYABLE) == Bytes{CK_FALSE} &&
                      get_attr(r, x.h, o, CKA_DESTROYABLE) == Bytes{CK_FALSE},
              w + "not copyable, not destroyable");
        check(get_attr(r, x.h, o, CKA_LABEL) == Bytes({'r', 'e', 'l', 'e', 'a', 's', 'e', ' ', 'k', 'e', 'y'}),
              w + "label");
        check(get_attr(r, x.h, o, CKA_ID) == Bytes{3}, w + "id is the slot number");
        const Bytes unique = get_attr(r, x.h, o, CKA_UNIQUE_ID);
        check(std::string(unique.begin(), unique.end()) == uid, w + "unique id is the SHA-256 of the public key");
        check(get_attr(r, x.h, o, CKA_LOCAL) == Bytes{CK_TRUE}, w + "made in the device");
        check(as_ulong(get_attr(r, x.h, o, CKA_KEY_GEN_MECHANISM)) == CKM_ML_DSA_KEY_PAIR_GEN,
              w + "generation mechanism");
        check(as_ulong(get_attr(r, x.h, o, CKA_ALLOWED_MECHANISMS)) == CKM_ML_DSA, w + "allowed mechanisms");
        check(get_attr(r, x.h, o, CKA_DERIVE) == Bytes{CK_FALSE}, w + "no derive");
        check(get_attr(r, x.h, o, CKA_PUBLIC_KEY_INFO) == der_public_key_info(x.key3.get()),
              w + "public key info is the DER SubjectPublicKeyInfo of OpenSSL");
        CK_RV rv2;
        check(get_attr(r, x.h, o, CKA_START_DATE, &rv2).empty() && rv2 == CKR_OK, w + "no start date");
        check(get_attr(r, x.h, o, CKA_SUBJECT, &rv2).empty() && rv2 == CKR_OK, w + "empty subject");
    }
    check(get_attr(r, x.h, priv3, CKA_SIGN) == Bytes{CK_TRUE} &&
                  get_attr(r, x.h, priv3, CKA_SENSITIVE) == Bytes{CK_TRUE} &&
                  get_attr(r, x.h, priv3, CKA_EXTRACTABLE) == Bytes{CK_FALSE} &&
                  get_attr(r, x.h, priv3, CKA_NEVER_EXTRACTABLE) == Bytes{CK_TRUE} &&
                  get_attr(r, x.h, priv3, CKA_ALWAYS_SENSITIVE) == Bytes{CK_TRUE} &&
                  get_attr(r, x.h, priv3, CKA_ALWAYS_AUTHENTICATE) == Bytes{CK_FALSE},
          "private key: signs, sensitive, never extractable, no extra authentication");
    check(get_attr(r, x.h, priv3, CKA_DECRYPT) == Bytes{CK_FALSE} &&
                  get_attr(r, x.h, priv3, CKA_UNWRAP) == Bytes{CK_FALSE} &&
                  get_attr(r, x.h, priv3, CKA_SIGN_RECOVER) == Bytes{CK_FALSE},
          "private key: nothing else");
    check(get_attr(r, x.h, pub3, CKA_VERIFY) == Bytes{CK_TRUE} &&
                  get_attr(r, x.h, pub3, CKA_ENCRYPT) == Bytes{CK_FALSE} &&
                  get_attr(r, x.h, pub3, CKA_WRAP) == Bytes{CK_FALSE},
          "public key: verifies, nothing else");
    check(get_attr(r, x.h, pub3, CKA_VALUE) == pk, "the public key object has the 2592 bytes of the public key");
}

/* secret, unknown and too small, and the order in which the spec ranks them */
static void test_attribute_errors(Fixture &x, CK_OBJECT_HANDLE priv3, CK_OBJECT_HANDLE pub3) {
    Rig &r = x.rig;
    CK_RV rv3;
    CK_ATTRIBUTE value = attr(CKA_VALUE, nullptr, 0);
    rv3 = r.f->C_GetAttributeValue(x.h, priv3, &value, 1);
    check_rv(rv3, CKR_ATTRIBUTE_SENSITIVE, "the value of a private key is secret");
    check(value.ulValueLen == CK_UNAVAILABLE_INFORMATION, "and its length is marked unavailable");
    CK_ATTRIBUTE modulus = attr(CKA_MODULUS, nullptr, 0);
    check_rv(r.f->C_GetAttributeValue(x.h, pub3, &modulus, 1), CKR_ATTRIBUTE_TYPE_INVALID,
             "an attribute that the key does not have");
    check_rv(r.f->C_GetAttributeValue(x.h, pub3, &modulus, 0), CKR_OK, "no attributes asked");
    CK_ATTRIBUTE sign_of_public = attr(CKA_SIGN, nullptr, 0);
    check_rv(r.f->C_GetAttributeValue(x.h, pub3, &sign_of_public, 1), CKR_ATTRIBUTE_TYPE_INVALID,
             "a public key has no CKA_SIGN");
    uint8_t small[4];
    CK_ATTRIBUTE tiny = attr(CKA_VALUE, small, sizeof small);
    check_rv(r.f->C_GetAttributeValue(x.h, pub3, &tiny, 1), CKR_BUFFER_TOO_SMALL, "a buffer that is too small");
    check(tiny.ulValueLen == CK_UNAVAILABLE_INFORMATION, "its length is marked unavailable");
    CK_ATTRIBUTE mixed[3] = {attr(CKA_VALUE, small, sizeof small), attr(CKA_MODULUS, nullptr, 0),
                             attr(CKA_VALUE, nullptr, 0)};
    check_rv(r.f->C_GetAttributeValue(x.h, priv3, mixed, 3), CKR_ATTRIBUTE_SENSITIVE,
             "secret ranks before unknown and too small");
    CK_ATTRIBUTE mixed2[2] = {attr(CKA_VALUE, small, sizeof small), attr(CKA_MODULUS, nullptr, 0)};
    check_rv(r.f->C_GetAttributeValue(x.h, pub3, mixed2, 2), CKR_ATTRIBUTE_TYPE_INVALID,
             "unknown ranks before too small");
    CK_ATTRIBUTE ok_and_bad[2] = {attr(CKA_CLASS, nullptr, 0), attr(CKA_MODULUS, nullptr, 0)};
    r.f->C_GetAttributeValue(x.h, pub3, ok_and_bad, 2);
    check(ok_and_bad[0].ulValueLen == sizeof(CK_ULONG), "the good attributes of a mixed request are still answered");
    check_rv(r.f->C_GetAttributeValue(x.h, 0x77777, &value, 1), CKR_OBJECT_HANDLE_INVALID, "an unknown handle");
    check_rv(r.f->C_GetAttributeValue(9999, pub3, &value, 1), CKR_SESSION_HANDLE_INVALID, "an unknown session");
    check_rv(r.f->C_GetAttributeValue(x.h, pub3, nullptr, 2), CKR_ARGUMENTS_BAD, "no template");
}

static void test_object_sizes(Fixture &x, CK_OBJECT_HANDLE priv3, CK_OBJECT_HANDLE pub3) {
    Rig &r = x.rig;
    CK_ULONG size_pub = 0, size_priv = 0;
    check_rv(r.f->C_GetObjectSize(x.h, pub3, &size_pub), CKR_OK, "object size of the public key");
    check_rv(r.f->C_GetObjectSize(x.h, priv3, &size_priv), CKR_OK, "object size of the private key");
    check(size_pub > 2592 + 2610 && size_priv > 2610 && size_priv < size_pub - 2000,
          "the public key object holds the key twice (value and info), the private one only the info");
    check_rv(r.f->C_GetObjectSize(x.h, 0x77777, &size_pub), CKR_OBJECT_HANDLE_INVALID,
             "object size of an unknown handle");
}

static void test_find_and_attributes() {
    Fixture x;
    Rig &r = x.rig;
    x.login();
    CK_RV rv;
    std::vector<CK_OBJECT_HANDLE> all = find(r, x.h, {}, &rv);
    check_rv(rv, CKR_OK, "search after the login");
    check(all.size() == 4, "two keys, two objects each (the damaged and the empty slots show nothing)");

    const CK_OBJECT_HANDLE priv3 = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    const CK_OBJECT_HANDLE pub3 = one(find_class(r, x.h, CKO_PUBLIC_KEY, "release key"));
    const CK_OBJECT_HANDLE priv12 = one(find_class(r, x.h, CKO_PRIVATE_KEY, "test"));
    check(priv3 != 0 && pub3 != 0 && priv12 != 0 && priv3 != pub3 && priv3 != priv12, "each object has its own handle");
    check(priv3 == ((1ul << 16) | (3 << 1) | 1) && pub3 == ((1ul << 16) | (3 << 1)),
          "a handle is made from the token and the slot, so it stays the same");
    check(all[0] == priv3 && all[1] == pub3, "the order is by slot, the private key first");
    std::vector<CK_OBJECT_HANDLE> again = find(r, x.h, {});
    check(again == all, "a second search gives the same handles");
    test_key_attributes(x, priv3, pub3);
    test_attribute_errors(x, priv3, pub3);
    test_object_sizes(x, priv3, pub3);
}

static void test_search_templates() {
    Fixture x;
    Rig &r = x.rig;
    x.login();
    const CK_OBJECT_CLASS priv = CKO_PRIVATE_KEY, pub = CKO_PUBLIC_KEY;
    const CK_KEY_TYPE ml = CKK_ML_DSA;
    const CK_BBOOL yes = CK_TRUE;
    const uint8_t id3 = 3, id12 = 12;
    const CK_ULONG set = CKP_ML_DSA_87;
    const std::string uid3 = hex(sha256(x.unit->fake.slots[3].pk).data(), 32);
    auto count = [&](std::vector<CK_ATTRIBUTE> t) { return find(r, x.h, t).size(); };

    check(count({attr(CKA_CLASS, &priv, sizeof priv)}) == 2, "class private key: 2");
    check(count({attr(CKA_CLASS, &pub, sizeof pub)}) == 2, "class public key: 2");
    check(count({attr(CKA_KEY_TYPE, &ml, sizeof ml)}) == 4, "key type ML-DSA: 4");
    check(count({attr(CKA_PARAMETER_SET, &set, sizeof set)}) == 4, "parameter set ML-DSA-87: 4");
    check(count({attr(CKA_ID, &id3, 1)}) == 2, "id 3: the private and the public key");
    check(count({attr(CKA_ID, &id12, 1)}) == 2, "id 12: the private and the public key");
    check(count({attr(CKA_ID, &id3, 1), attr(CKA_CLASS, &pub, sizeof pub)}) == 1, "id 3 and public: 1");
    check(count({attr(CKA_LABEL, "test", 4)}) == 2, "label test: 2");
    check(count({attr(CKA_LABEL, "tes", 3)}) == 0, "a label that is a part of another one does not match");
    check(count({attr(CKA_LABEL, "nothing", 7)}) == 0, "a label that no key has");
    check(count({attr(CKA_UNIQUE_ID, uid3.data(), uid3.size())}) == 2, "the unique id of slot 3: 2");
    check(count({attr(CKA_SIGN, &yes, 1)}) == 2, "can sign: the two private keys");
    check(count({attr(CKA_VERIFY, &yes, 1)}) == 2, "can verify: the two public keys");
    check(count({attr(CKA_VALUE, x.unit->fake.slots[3].pk.data(), 2592)}) == 1,
          "the value of a public key finds that key");
    check(count({attr(CKA_MODULUS, "x", 1)}) == 0, "an attribute that no key has matches nothing");
    check(count({attr(CKA_CLASS, &priv, 1)}) == 0, "a value of the wrong size matches nothing");
    const CK_BBOOL no = CK_FALSE;
    check(count({attr(CKA_SENSITIVE, &yes, 1), attr(CKA_EXTRACTABLE, &no, 1)}) == 2,
          "sensitive and not extractable: the private keys");

    CK_RV rv;
    find(r, x.h, {attr(CKA_CLASS, nullptr, 8)}, &rv);
    check_rv(rv, CKR_ARGUMENTS_BAD, "a template value that is NULL with a length");
    check_rv(r.f->C_FindObjectsInit(x.h, nullptr, 2), CKR_ARGUMENTS_BAD, "a template count without a template");

    /* the way the operations work */
    check_rv(r.f->C_FindObjectsInit(x.h, nullptr, 0), CKR_OK, "search with no template finds everything");
    CK_OBJECT_HANDLE got[3];
    CK_ULONG n = 99;
    check_rv(r.f->C_FindObjectsInit(x.h, nullptr, 0), CKR_OPERATION_ACTIVE, "a second search while one is active");
    check_rv(r.f->C_FindObjects(x.h, got, 3, &n), CKR_OK, "the first 3");
    check(n == 3, "3 objects");
    check_rv(r.f->C_FindObjects(x.h, got, 3, &n), CKR_OK, "the rest");
    check(n == 1, "1 object");
    check_rv(r.f->C_FindObjects(x.h, got, 3, &n), CKR_OK, "and no more");
    check(n == 0, "0 objects");
    check_rv(r.f->C_FindObjects(x.h, got, 0, &n), CKR_OK, "a request for no objects");
    check_rv(r.f->C_FindObjects(x.h, nullptr, 3, &n), CKR_ARGUMENTS_BAD, "no place for the handles");
    check_rv(r.f->C_FindObjectsFinal(x.h), CKR_OK, "final");
    check_rv(r.f->C_FindObjectsFinal(x.h), CKR_OPERATION_NOT_INITIALIZED, "final again");
    check_rv(r.f->C_FindObjects(x.h, got, 3, &n), CKR_OPERATION_NOT_INITIALIZED, "objects without a search");
    check_rv(r.f->C_FindObjectsInit(9999, nullptr, 0), CKR_SESSION_HANDLE_INVALID, "an unknown session");
    r.f->C_FindObjectsInit(x.h, nullptr, 0);
    check_rv(r.f->C_SessionCancel(x.h, CKF_FIND_OBJECTS), CKR_OK, "C_SessionCancel ends a search");
    check_rv(r.f->C_FindObjectsFinal(x.h), CKR_OPERATION_NOT_INITIALIZED, "so there is none to end");
}

static void test_object_changes_and_logout() {
    Fixture x;
    Rig &r = x.rig;
    x.login();
    CK_OBJECT_HANDLE priv3 = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    CK_OBJECT_HANDLE pub3 = one(find_class(r, x.h, CKO_PUBLIC_KEY, "release key"));

    /* a new key in another slot shows at the next search, the old handles do not change */
    auto key7 = add_key(*x.unit, 7, "new", 1700001000);
    std::vector<CK_OBJECT_HANDLE> all = find(r, x.h, {});
    check(all.size() == 6, "a key that was made in the device shows after the next search");
    check(one(find_class(r, x.h, CKO_PUBLIC_KEY, "release key")) == pub3, "the handles of the old keys stay");

    /* a key that is deleted is gone */
    x.unit->fake.slots[12].state = 0;
    all = find(r, x.h, {});
    check(all.size() == 4, "a key that was deleted is gone after the next search");
    CK_ATTRIBUTE a = attr(CKA_CLASS, nullptr, 0);
    CK_OBJECT_HANDLE gone = (1ul << 16) | (12 << 1);
    check_rv(r.f->C_GetAttributeValue(x.h, gone, &a, 1), CKR_OBJECT_HANDLE_INVALID, "and its handle is not valid");

    /* a key that is replaced in its slot has the new value */
    const Bytes old_value = get_attr(r, x.h, pub3, CKA_VALUE);
    auto replacement = add_key(*x.unit, 3, "release key", 1700009999);
    find(r, x.h, {});
    const Bytes new_value = get_attr(r, x.h, pub3, CKA_VALUE);
    check(new_value == x.unit->fake.slots[3].pk && new_value != old_value,
          "a replaced key: the same handle, the new value");
    x.key3 = replacement;

    /* the objects belong to the login */
    check_rv(r.f->C_Logout(x.h), CKR_OK, "logout");
    check(find(r, x.h, {}).empty(), "after the logout no object is found");
    check_rv(r.f->C_GetAttributeValue(x.h, pub3, &a, 1), CKR_OBJECT_HANDLE_INVALID, "and the handles are not valid");
    x.login();
    check(find(r, x.h, {}).size() == 4 && one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key")) == priv3,
          "after the next login they are back with the same handles");
}

static void test_handle_of_another_token() {
    Rig r2(2);
    Unit &u1 = *r2.world.units[0], &u2 = *r2.world.units[1];
    add_key(u1, 5, "one", 1);
    add_key(u2, 5, "two", 2);
    CK_SESSION_HANDLE s1 = r2.open(r2.slot_of(u1)), s2 = r2.open(r2.slot_of(u2));
    r2.login(s1, kUser);
    r2.login(s2, kUser);
    CK_OBJECT_HANDLE o1 = one(find_class(r2, s1, CKO_PUBLIC_KEY, "one"));
    CK_OBJECT_HANDLE o2 = one(find_class(r2, s2, CKO_PUBLIC_KEY, "two"));
    check(o1 != 0 && o2 != 0 && o1 != o2, "two tokens, two handles");
    CK_ATTRIBUTE b = attr(CKA_LABEL, nullptr, 0);
    check_rv(r2.f->C_GetAttributeValue(s1, o2, &b, 1), CKR_OBJECT_HANDLE_INVALID, "the object of the other token");
}

/* what is refused, before anything is sent to the device */
static void test_sign_refusals(Fixture &x, const Bytes &msg, const CK_OBJECT_HANDLE bogus, CK_OBJECT_HANDLE priv3,
                               CK_OBJECT_HANDLE pub3, const Bytes &pk) {
    Rig &r = x.rig;
    CK_MECHANISM plain = mech(nullptr);
    const int frames = x.unit->fake.frames_opened;
    CK_MECHANISM wrong = {CKM_RSA_PKCS, nullptr, 0};
    check_rv(r.f->C_SignInit(x.h, &wrong, priv3), CKR_MECHANISM_INVALID, "another mechanism");
    CK_MECHANISM hashed = {CKM_HASH_ML_DSA, nullptr, 0};
    check_rv(r.f->C_SignInit(x.h, &hashed, priv3), CKR_MECHANISM_INVALID, "the pre-hash mechanism");
    check_rv(r.f->C_SignInit(x.h, nullptr, priv3), CKR_ARGUMENTS_BAD, "no mechanism");
    CK_MECHANISM junk = {CKM_ML_DSA, &junk, 3};
    check_rv(r.f->C_SignInit(x.h, &junk, priv3), CKR_MECHANISM_PARAM_INVALID, "a parameter of the wrong size");
    CK_MECHANISM lone = {CKM_ML_DSA, nullptr, 8};
    check_rv(r.f->C_SignInit(x.h, &lone, priv3), CKR_MECHANISM_PARAM_INVALID, "a parameter length without a parameter");
    CK_SIGN_ADDITIONAL_CONTEXT p = {CKH_DETERMINISTIC_REQUIRED, nullptr, 0};
    CK_MECHANISM m = mech(&p);
    check_rv(r.f->C_SignInit(x.h, &m, priv3), CKR_MECHANISM_PARAM_INVALID, "a deterministic signature cannot be made");
    p.hedgeVariant = 77;
    check_rv(r.f->C_SignInit(x.h, &m, priv3), CKR_MECHANISM_PARAM_INVALID, "an unknown hedge type");
    const Bytes long_ctx(256, 'c');
    p = {CKH_HEDGE_PREFERRED, const_cast<uint8_t *>(long_ctx.data()), 256};
    check_rv(r.f->C_SignInit(x.h, &m, priv3), CKR_MECHANISM_PARAM_INVALID, "a context of 256 bytes");
    p = {CKH_HEDGE_PREFERRED, nullptr, 3};
    check_rv(r.f->C_SignInit(x.h, &m, priv3), CKR_MECHANISM_PARAM_INVALID, "a context length without a context");
    check_rv(r.f->C_SignInit(x.h, &plain, pub3), CKR_KEY_TYPE_INCONSISTENT, "a public key does not sign");
    check_rv(r.f->C_SignInit(x.h, &plain, bogus), CKR_KEY_HANDLE_INVALID, "a handle of no key");
    check_rv(r.f->C_SignInit(9999, &plain, priv3), CKR_SESSION_HANDLE_INVALID, "an unknown session");
    check(x.unit->fake.frames_opened == frames, "none of them reached the device");
    check_rv(r.f->C_Sign(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), nullptr, nullptr),
             CKR_OPERATION_NOT_INITIALIZED, "C_Sign without C_SignInit");
}

/* the plain signature: the length query, a buffer that is too small, then the signature */
static void test_sign_plain(Fixture &x, const Bytes &msg, const CK_OBJECT_HANDLE bogus, CK_OBJECT_HANDLE priv3,
                            CK_OBJECT_HANDLE pub3, const Bytes &pk) {
    Rig &r = x.rig;
    CK_MECHANISM plain = mech(nullptr);
    CK_SIGN_ADDITIONAL_CONTEXT p = {CKH_HEDGE_PREFERRED, nullptr, 0};
    CK_MECHANISM m = mech(&p);
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_OK, "C_SignInit");
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_OPERATION_ACTIVE, "a second C_SignInit");
    CK_ULONG len = 0;
    const int before = x.unit->fake.frames_opened;
    check_rv(r.f->C_Sign(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), nullptr, &len), CKR_OK,
             "the length of the signature");
    check(len == 4627 && x.unit->fake.frames_opened == before, "it is 4627 and the device was not asked");
    Bytes sig(4627);
    CK_ULONG small = 100;
    check_rv(r.f->C_Sign(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), sig.data(), &small), CKR_BUFFER_TOO_SMALL,
             "a buffer that is too small");
    check(small == 4627, "it says what is needed");
    len = sig.size();
    check_rv(r.f->C_Sign(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), sig.data(), &len), CKR_OK,
             "the signature");
    check(len == 4627, "4627 bytes");
    check(tectrosigner::verify(pk, msg, sig), "it verifies with the library");
    check(!tectrosigner::verify(pk, msg, sig, Bytes{'x'}), "and not with a context");
    check_rv(r.f->C_Sign(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), sig.data(), &len),
             CKR_OPERATION_NOT_INITIALIZED, "the operation ended with the signature");

    /* the parameter that pkcs11-tool sends: all zero (hedge preferred, no context) */
    p = {CKH_HEDGE_PREFERRED, nullptr, 0};
    check_rv(r.f->C_SignInit(x.h, &m, priv3), CKR_OK, "a zero parameter");
    Bytes sig2(4627);
    len = sig2.size();
    check_rv(r.f->C_Sign(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), sig2.data(), &len), CKR_OK,
             "signature with a zero parameter");
    check(tectrosigner::verify(pk, msg, sig2) && sig2 != sig,
          "it verifies and it differs from the first one (the device signs hedged)");
}

/* hedge required, with an empty context that has a pointer */
static void test_sign_hedge_and_contexts(Fixture &x, const Bytes &msg, const CK_OBJECT_HANDLE bogus,
                                         CK_OBJECT_HANDLE priv3, CK_OBJECT_HANDLE pub3, const Bytes &pk) {
    Rig &r = x.rig;
    CK_MECHANISM plain = mech(nullptr);
    CK_SIGN_ADDITIONAL_CONTEXT p = {CKH_HEDGE_PREFERRED, nullptr, 0};
    CK_MECHANISM m = mech(&p);
    Bytes sig2(4627);
    CK_ULONG len = 0;
    const uint8_t anything = 0;
    p = {CKH_HEDGE_REQUIRED, const_cast<uint8_t *>(&anything), 0};
    check_rv(r.f->C_SignInit(x.h, &m, priv3), CKR_OK, "hedge required");
    len = sig2.size();
    check_rv(r.f->C_Sign(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), sig2.data(), &len), CKR_OK,
             "signature, hedge required");
    check(tectrosigner::verify(pk, msg, sig2), "it verifies with an empty context");

    /* contexts */
    for (size_t n : {size_t(1), size_t(7), size_t(255)}) {
        const Bytes ctx(n, 'k');
        p = {CKH_HEDGE_PREFERRED, const_cast<uint8_t *>(ctx.data()), static_cast<CK_ULONG>(n)};
        check_rv(r.f->C_SignInit(x.h, &m, priv3), CKR_OK, "context of " + std::to_string(n) + " bytes");
        len = sig2.size();
        check_rv(r.f->C_Sign(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), sig2.data(), &len), CKR_OK,
                 "signature with a context of " + std::to_string(n));
        check(tectrosigner::verify(pk, msg, sig2, ctx), "it verifies with that context (library)");
        check(!tectrosigner::verify(pk, msg, sig2), "and not without it");
        check(!tectrosigner::verify(pk, msg, sig2, Bytes(n, 'j')), "and not with another one");
    }
}

/* an empty message, and no data at all */
static void test_sign_empty_message(Fixture &x, const Bytes &msg, const CK_OBJECT_HANDLE bogus, CK_OBJECT_HANDLE priv3,
                                    CK_OBJECT_HANDLE pub3, const Bytes &pk) {
    Rig &r = x.rig;
    CK_MECHANISM plain = mech(nullptr);
    Bytes sig2(4627);
    CK_ULONG len = 0;
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_OK, "C_SignInit for an empty message");
    len = sig2.size();
    check_rv(r.f->C_Sign(x.h, nullptr, 0, sig2.data(), &len), CKR_OK, "an empty message");
    check(tectrosigner::verify(pk, ByteView(), sig2), "its signature verifies");
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_OK, "C_SignInit for data that is NULL");
    len = sig2.size();
    check_rv(r.f->C_Sign(x.h, nullptr, 5, sig2.data(), &len), CKR_ARGUMENTS_BAD, "data that is NULL with a length");
    check_rv(r.f->C_Sign(x.h, nullptr, 0, sig2.data(), &len), CKR_OPERATION_NOT_INITIALIZED,
             "the operation ended with that error");
}

/* the signature goes with the key of the object: the other slot gives another signature */
static void test_sign_other_keys_and_sessions(Fixture &x, const Bytes &msg, const CK_OBJECT_HANDLE bogus,
                                              CK_OBJECT_HANDLE priv3, CK_OBJECT_HANDLE pub3, const Bytes &pk) {
    Rig &r = x.rig;
    CK_MECHANISM plain = mech(nullptr);
    Bytes sig2(4627);
    CK_ULONG len = 0;
    const CK_OBJECT_HANDLE priv12 = one(find_class(r, x.h, CKO_PRIVATE_KEY, "test"));
    r.f->C_SignInit(x.h, &plain, priv12);
    len = sig2.size();
    check_rv(r.f->C_Sign(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), sig2.data(), &len), CKR_OK,
             "signature with the key of slot 12");
    check(tectrosigner::verify(x.unit->fake.slots[12].pk, msg, sig2) && !tectrosigner::verify(pk, msg, sig2),
          "it verifies with the key of slot 12 and not with the key of slot 3");

    /* C_SessionCancel ends a signing operation */
    r.f->C_SignInit(x.h, &plain, priv3);
    check_rv(r.f->C_SessionCancel(x.h, CKF_SIGN), CKR_OK, "C_SessionCancel");
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_OK, "a new operation after the cancel");
    r.f->C_SessionCancel(x.h, CKF_SIGN);

    /* another session of the token can use the same handle */
    CK_SESSION_HANDLE other = r.open(x.id);
    check_rv(r.f->C_SignInit(other, &plain, priv3), CKR_OK, "a handle works in another session of the token");
    len = sig2.size();
    check_rv(r.f->C_Sign(other, const_cast<uint8_t *>(msg.data()), msg.size(), sig2.data(), &len), CKR_OK,
             "and signs there");
    check(tectrosigner::verify(pk, msg, sig2), "that signature verifies too");
    r.f->C_CloseSession(other);
}

static void test_sign() {
    Fixture x;
    Rig &r = x.rig;
    const Bytes msg = {'t', 'h', 'e', ' ', 'm', 'e', 's', 's', 'a', 'g', 'e'};
    const CK_OBJECT_HANDLE bogus = (1ul << 16) | (9 << 1) | 1;
    CK_MECHANISM plain = mech(nullptr);

    check_rv(r.f->C_SignInit(x.h, &plain, 1), CKR_USER_NOT_LOGGED_IN, "signing without a login");
    x.login();
    const CK_OBJECT_HANDLE priv3 = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    const CK_OBJECT_HANDLE pub3 = one(find_class(r, x.h, CKO_PUBLIC_KEY, "release key"));
    const Bytes pk = x.unit->fake.slots[3].pk;
    test_sign_refusals(x, msg, bogus, priv3, pub3, pk);
    test_sign_plain(x, msg, bogus, priv3, pub3, pk);
    test_sign_hedge_and_contexts(x, msg, bogus, priv3, pub3, pk);
    test_sign_empty_message(x, msg, bogus, priv3, pub3, pk);
    test_sign_other_keys_and_sessions(x, msg, bogus, priv3, pub3, pk);
}

static void test_sign_failures() {
    Fixture x;
    Rig &r = x.rig;
    x.login();
    const Bytes msg = {'m'};
    const CK_OBJECT_HANDLE priv3 = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    CK_MECHANISM plain = mech(nullptr);
    Bytes sig(4627);
    CK_ULONG len = sig.size();
    auto do_sign = [&]() {
        len = sig.size();
        return r.f->C_Sign(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), sig.data(), &len);
    };

    /* a key that is replaced between the init and the sign never signs under the old object */
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_OK, "init");
    add_key(*x.unit, 3, "release key", 1700000000); /* a new key, same label and time */
    check_rv(do_sign(), CKR_KEY_HANDLE_INVALID, "the key in the slot is not the key of the object any more");
    check_rv(do_sign(), CKR_OPERATION_NOT_INITIALIZED, "and the operation ended");
    CK_ATTRIBUTE probe = attr(CKA_CLASS, nullptr, 0);
    check_rv(r.f->C_GetAttributeValue(x.h, priv3, &probe, 1), CKR_OBJECT_HANDLE_INVALID,
             "the out of date object is dropped");

    /* a slot that was emptied */
    find(r, x.h, {}); /* the module learns the new key */
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_OK, "init again");
    x.unit->fake.slots[3].state = 0;
    check_rv(do_sign(), CKR_KEY_HANDLE_INVALID, "an empty slot");
    CK_ATTRIBUTE probe2 = attr(CKA_CLASS, nullptr, 0);
    check_rv(r.f->C_GetAttributeValue(x.h, priv3, &probe2, 1), CKR_OBJECT_HANDLE_INVALID, "and its object is dropped");
    add_key(*x.unit, 3, "release key", 1700000100);
    find(r, x.h, {});

    /* a signature that does not verify is never returned */
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_OK, "init for a bad signature");
    x.unit->fake.corrupt_signature = true;
    std::fill(sig.begin(), sig.end(), 0);
    check_rv(do_sign(), CKR_DEVICE_ERROR, "a signature that does not verify");
    check(std::all_of(sig.begin(), sig.end(), [](uint8_t c) { return c == 0; }),
          "and nothing was written to the buffer");
    x.unit->fake.corrupt_signature = false;
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_OK, "the session still works");
    check_rv(do_sign(), CKR_OK, "and signs again");

    /* the login ends between the init and the sign */
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_OK, "init before a logout");
    r.f->C_Logout(x.h);
    check_rv(do_sign(), CKR_USER_NOT_LOGGED_IN, "after the logout");
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_USER_NOT_LOGGED_IN, "and a new init");
    x.login();
    const CK_OBJECT_HANDLE again = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    check_rv(r.f->C_SignInit(x.h, &plain, again), CKR_OK, "after a new login");
    check_rv(do_sign(), CKR_OK, "it signs");

    /* the device is unplugged in the middle */
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_OK, "init before the cable is pulled");
    x.unit->broken = true;
    check_rv(do_sign(), CKR_DEVICE_REMOVED, "the cable is pulled");
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_DEVICE_REMOVED, "and the session is lost");
    x.unit->broken = false;
}

/* A cut off answer during C_Sign: the library opens a new session and repeats the command. The login is gone in it, and
 * the library does not log in by itself, so the module reports CKR_USER_NOT_LOGGED_IN, forgets the login, and C_Login
 * works again. */
static void test_login_lost_after_retry() {
    Fixture x;
    Rig &r = x.rig;
    x.login();
    const Bytes msg = {'m'};
    const CK_OBJECT_HANDLE priv3 = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    CK_MECHANISM plain = mech(nullptr);
    Bytes sig(4627);
    CK_ULONG len = sig.size();
    const int logins = x.unit->fake.login_commands;
    check_rv(r.f->C_SignInit(x.h, &plain, priv3), CKR_OK, "init");
    x.unit->fake.tamper_next = FakeDevice::Truncate;
    check_rv(r.f->C_Sign(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), sig.data(), &len), CKR_USER_NOT_LOGGED_IN,
             "a cut off answer: the repeat has no login");
    check(x.unit->fake.login_commands == logins, "no PIN was sent again");
    CK_SESSION_INFO si;
    check_rv(r.f->C_GetSessionInfo(x.h, &si), CKR_OK, "session info");
    check(si.state == CKS_RO_PUBLIC_SESSION, "the token is logged out");
    check_rv(r.login(x.h, kUser), CKR_OK, "C_Login works again");
    const CK_OBJECT_HANDLE again = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    check_rv(r.f->C_SignInit(x.h, &plain, again), CKR_OK, "init again");
    len = sig.size();
    check_rv(r.f->C_Sign(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), sig.data(), &len), CKR_OK,
             "and C_Sign works");
}

/* C_VerifyInit with the context as a parameter, then C_Verify. 0xFFFF when the init is refused. */
static CK_RV verify_with(Fixture &x, CK_OBJECT_HANDLE pub3, const Bytes &m, const Bytes &s, const Bytes &ctx) {
    Rig &r = x.rig;
    CK_SIGN_ADDITIONAL_CONTEXT p = {CKH_HEDGE_PREFERRED, const_cast<uint8_t *>(ctx.data()),
                                    static_cast<CK_ULONG>(ctx.size())};
    CK_MECHANISM mm = mech(&p);
    if (r.f->C_VerifyInit(x.h, &mm, pub3) != CKR_OK) {
        return CK_RV(0xFFFF);
    }
    return r.f->C_Verify(x.h, const_cast<uint8_t *>(m.data()), m.size(), const_cast<uint8_t *>(s.data()), s.size());
}

static void test_verify_openssl_signature(Fixture &x, const Bytes &msg, Bytes &plain_sig, CK_OBJECT_HANDLE pub3,
                                          CK_OBJECT_HANDLE priv3, CK_OBJECT_HANDLE bogus) {
    Rig &r = x.rig;
    CK_MECHANISM plain = mech(nullptr);
    const int frames = x.unit->fake.frames_opened;
    check_rv(r.f->C_VerifyInit(x.h, &plain, pub3), CKR_OK, "C_VerifyInit");
    check_rv(r.f->C_VerifyInit(x.h, &plain, pub3), CKR_OPERATION_ACTIVE, "a second C_VerifyInit");
    check_rv(r.f->C_Verify(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), plain_sig.data(), plain_sig.size()),
             CKR_OK, "a signature of OpenSSL");
    check(x.unit->fake.frames_opened == frames, "the device was not used");
    check_rv(r.f->C_Verify(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), plain_sig.data(), plain_sig.size()),
             CKR_OPERATION_NOT_INITIALIZED, "the operation ended");
}

static void test_verify_contexts_and_damage(Fixture &x, const Bytes &msg, Bytes &plain_sig, CK_OBJECT_HANDLE pub3,
                                            CK_OBJECT_HANDLE priv3, CK_OBJECT_HANDLE bogus) {
    Rig &r = x.rig;
    EVP_PKEY *key = x.key3.get();
    const Bytes ctx = {'a', 'b', 'c'};
    Bytes ctx_sig = openssl_sign(key, msg, ctx);
    check_rv(verify_with(x, pub3, msg, ctx_sig, ctx), CKR_OK, "a signature of OpenSSL with a context");
    check_rv(verify_with(x, pub3, msg, ctx_sig, {}), CKR_SIGNATURE_INVALID, "...without the context");
    check_rv(verify_with(x, pub3, msg, ctx_sig, Bytes{'x'}), CKR_SIGNATURE_INVALID, "...with another context");
    check_rv(verify_with(x, pub3, msg, plain_sig, ctx), CKR_SIGNATURE_INVALID,
             "a signature without a context, checked with one");
    Bytes other = msg;
    other[0] ^= 1;
    check_rv(verify_with(x, pub3, other, plain_sig, {}), CKR_SIGNATURE_INVALID, "another message");
    Bytes bad = plain_sig;
    bad[100] ^= 1;
    check_rv(verify_with(x, pub3, msg, bad, {}), CKR_SIGNATURE_INVALID, "a damaged signature");
    Bytes shorter(plain_sig.begin(), plain_sig.end() - 1);
    check_rv(verify_with(x, pub3, msg, shorter, {}), CKR_SIGNATURE_LEN_RANGE, "a signature of the wrong length");
    check_rv(verify_with(x, pub3, msg, Bytes(), {}), CKR_SIGNATURE_LEN_RANGE, "no signature");
}

/* a deterministic request is ignored on verification */
static void test_verify_refusals(Fixture &x, const Bytes &msg, Bytes &plain_sig, CK_OBJECT_HANDLE pub3,
                                 CK_OBJECT_HANDLE priv3, CK_OBJECT_HANDLE bogus) {
    Rig &r = x.rig;
    CK_MECHANISM plain = mech(nullptr);
    CK_SIGN_ADDITIONAL_CONTEXT det = {CKH_DETERMINISTIC_REQUIRED, nullptr, 0};
    CK_MECHANISM md = mech(&det);
    check_rv(r.f->C_VerifyInit(x.h, &md, pub3), CKR_OK, "verify with the deterministic hedge type");
    check_rv(r.f->C_Verify(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), plain_sig.data(), plain_sig.size()),
             CKR_OK, "...it is ignored");

    check_rv(r.f->C_VerifyInit(x.h, &plain, priv3), CKR_KEY_TYPE_INCONSISTENT, "the private key does not verify");
    CK_MECHANISM wrong = {CKM_RSA_PKCS, nullptr, 0};
    check_rv(r.f->C_VerifyInit(x.h, &wrong, pub3), CKR_MECHANISM_INVALID, "another mechanism");
    check_rv(r.f->C_VerifyInit(x.h, &plain, bogus), CKR_KEY_HANDLE_INVALID, "a handle of no key");
    check_rv(r.f->C_VerifyInit(9999, &plain, pub3), CKR_SESSION_HANDLE_INVALID, "an unknown session");
    check_rv(r.f->C_Verify(x.h, nullptr, 0, nullptr, 0), CKR_OPERATION_NOT_INITIALIZED, "verify without init");
    r.f->C_VerifyInit(x.h, &plain, pub3);
    check_rv(r.f->C_SessionCancel(x.h, CKF_VERIFY), CKR_OK, "C_SessionCancel ends a verification");
    check_rv(r.f->C_Verify(x.h, nullptr, 0, nullptr, 0), CKR_OPERATION_NOT_INITIALIZED, "so there is none");
}

/* the round trip: what the module signs, the module verifies */
static void test_verify_round_trip(Fixture &x, const Bytes &msg, Bytes &plain_sig, CK_OBJECT_HANDLE pub3,
                                   CK_OBJECT_HANDLE priv3, CK_OBJECT_HANDLE bogus) {
    Rig &r = x.rig;
    CK_OBJECT_HANDLE priv = priv3;
    for (const Bytes &c : {Bytes(), Bytes{'c', 't', 'x'}}) {
        CK_SIGN_ADDITIONAL_CONTEXT p = {CKH_HEDGE_PREFERRED, const_cast<uint8_t *>(c.data()),
                                        static_cast<CK_ULONG>(c.size())};
        CK_MECHANISM mm = mech(&p);
        Bytes sig(4627);
        CK_ULONG len = sig.size();
        r.f->C_SignInit(x.h, &mm, priv);
        check_rv(r.f->C_Sign(x.h, const_cast<uint8_t *>(msg.data()), msg.size(), sig.data(), &len), CKR_OK,
                 "the module signs");
        check_rv(verify_with(x, pub3, msg, sig, c), CKR_OK, "and its own verify accepts it");
        check(tectrosigner::verify(x.unit->fake.slots[3].pk, msg, sig, c), "and the library does");
        check(!c.empty() ? !tectrosigner::verify(x.unit->fake.slots[3].pk, msg, sig) : true,
              "and a signature with a context is not valid without it");
    }
}

/* C_VerifySignatureInit, C_VerifySignature, C_VerifySignatureUpdate and C_VerifySignatureFinal of PKCS#11 3.2 */
static void test_verify_signature_functions() {
    Fixture x;
    Rig &r = x.rig;
    x.login();
    CK_FUNCTION_LIST_3_2 *f = r.f;
    const CK_OBJECT_HANDLE pub3 = one(find_class(r, x.h, CKO_PUBLIC_KEY, "release key"));
    const CK_OBJECT_HANDLE priv3 = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    EVP_PKEY *key = x.key3.get();
    CK_MECHANISM plain = mech(nullptr);
    const Bytes msg = {'s', 'i', 'g', ' ', 'a', 't', ' ', 'i', 'n', 'i', 't'};
    Bytes sig = openssl_sign(key, msg, {});
    auto data = [](const Bytes &b) { return const_cast<uint8_t *>(b.data()); };

    /* one part */
    check_rv(f->C_VerifySignatureInit(x.h, &plain, pub3, data(sig), sig.size()), CKR_OK, "C_VerifySignatureInit");
    check_rv(f->C_VerifySignatureInit(x.h, &plain, pub3, data(sig), sig.size()), CKR_OPERATION_ACTIVE,
             "a second C_VerifySignatureInit");
    check_rv(f->C_VerifySignature(x.h, data(msg), msg.size()), CKR_OK, "C_VerifySignature accepts the signature");
    check_rv(f->C_VerifySignature(x.h, data(msg), msg.size()), CKR_OPERATION_NOT_INITIALIZED,
             "and it ended the operation");

    Bytes other = msg;
    other[0] ^= 1;
    f->C_VerifySignatureInit(x.h, &plain, pub3, data(sig), sig.size());
    check_rv(f->C_VerifySignature(x.h, data(other), other.size()), CKR_SIGNATURE_INVALID, "another message");
    check_rv(f->C_VerifySignature(x.h, data(msg), msg.size()), CKR_OPERATION_NOT_INITIALIZED,
             "a bad answer ends it too");

    Bytes shorter(sig.begin(), sig.end() - 1);
    f->C_VerifySignatureInit(x.h, &plain, pub3, data(shorter), shorter.size());
    check_rv(f->C_VerifySignature(x.h, data(msg), msg.size()), CKR_SIGNATURE_LEN_RANGE,
             "a signature of the wrong length");
    check_rv(f->C_VerifySignatureFinal(x.h), CKR_OPERATION_NOT_INITIALIZED, "which ends the operation");

    /* in parts, and with a context */
    const Bytes ctx = {'c', 't', 'x'};
    Bytes ctx_sig = openssl_sign(key, msg, ctx);
    CK_SIGN_ADDITIONAL_CONTEXT p = {CKH_HEDGE_PREFERRED, data(ctx), static_cast<CK_ULONG>(ctx.size())};
    CK_MECHANISM with_ctx = mech(&p);
    check_rv(f->C_VerifySignatureInit(x.h, &with_ctx, pub3, data(ctx_sig), ctx_sig.size()), CKR_OK,
             "init with a context");
    check_rv(f->C_VerifySignatureUpdate(x.h, data(msg), 4), CKR_OK, "a first part");
    check_rv(f->C_VerifySignatureUpdate(x.h, data(msg) + 4, msg.size() - 4), CKR_OK, "a second part");
    check_rv(f->C_VerifySignature(x.h, data(msg), msg.size()), CKR_OPERATION_ACTIVE,
             "the single part call after parts");
    check_rv(f->C_VerifySignatureFinal(x.h), CKR_OK, "C_VerifySignatureFinal accepts it");
    check_rv(f->C_VerifySignatureFinal(x.h), CKR_OPERATION_NOT_INITIALIZED, "and it ended the operation");
    f->C_VerifySignatureInit(x.h, &plain, pub3, data(ctx_sig), ctx_sig.size());
    f->C_VerifySignatureUpdate(x.h, data(msg), msg.size());
    check_rv(f->C_VerifySignatureFinal(x.h), CKR_SIGNATURE_INVALID,
             "the signature of a context does not verify without it");
    check_rv(f->C_VerifySignatureUpdate(x.h, data(msg), 1), CKR_OPERATION_NOT_INITIALIZED, "an update after the end");
    f->C_VerifySignatureInit(x.h, &plain, pub3, data(sig), sig.size());
    check_rv(f->C_VerifySignatureFinal(x.h), CKR_SIGNATURE_INVALID, "no part is the empty message");

    /* the two ways do not mix */
    f->C_VerifyInit(x.h, &plain, pub3);
    check_rv(f->C_VerifySignature(x.h, data(msg), msg.size()), CKR_OPERATION_NOT_INITIALIZED,
             "C_VerifySignature after C_VerifyInit");
    check_rv(f->C_VerifySignatureUpdate(x.h, data(msg), 1), CKR_OPERATION_NOT_INITIALIZED,
             "C_VerifySignatureUpdate after C_VerifyInit");
    check_rv(f->C_VerifySignatureFinal(x.h), CKR_OPERATION_NOT_INITIALIZED,
             "C_VerifySignatureFinal after C_VerifyInit");
    check_rv(f->C_Verify(x.h, data(msg), msg.size(), data(sig), sig.size()), CKR_OK,
             "the operation of C_VerifyInit is still there");
    f->C_VerifySignatureInit(x.h, &plain, pub3, data(sig), sig.size());
    check_rv(f->C_Verify(x.h, data(msg), msg.size(), data(sig), sig.size()), CKR_OPERATION_NOT_INITIALIZED,
             "C_Verify after C_VerifySignatureInit");
    check_rv(f->C_VerifyUpdate(x.h, data(msg), 1), CKR_OPERATION_NOT_INITIALIZED,
             "C_VerifyUpdate after C_VerifySignatureInit");
    check_rv(f->C_VerifyFinal(x.h, data(sig), sig.size()), CKR_OPERATION_NOT_INITIALIZED,
             "C_VerifyFinal after C_VerifySignatureInit");
    check_rv(f->C_VerifySignature(x.h, data(msg), msg.size()), CKR_OK,
             "the operation of C_VerifySignatureInit is still there");

    /* ending an operation, and the refusals */
    f->C_VerifySignatureInit(x.h, &plain, pub3, data(sig), sig.size());
    check_rv(f->C_VerifySignatureInit(x.h, nullptr, 0, nullptr, 0), CKR_OK, "no mechanism ends the operation");
    check_rv(f->C_VerifySignature(x.h, data(msg), msg.size()), CKR_OPERATION_NOT_INITIALIZED, "so there is none");
    f->C_VerifySignatureInit(x.h, &plain, pub3, data(sig), sig.size());
    check_rv(f->C_SessionCancel(x.h, CKF_VERIFY), CKR_OK, "C_SessionCancel ends it too");
    check_rv(f->C_VerifySignatureFinal(x.h), CKR_OPERATION_NOT_INITIALIZED, "so there is none after it");
    check_rv(f->C_VerifySignatureInit(x.h, &plain, priv3, data(sig), sig.size()), CKR_KEY_TYPE_INCONSISTENT,
             "the private key does not verify");
    check_rv(f->C_VerifySignatureInit(x.h, &plain, pub3, nullptr, 5), CKR_ARGUMENTS_BAD,
             "a signature that is NULL with a length");
    CK_MECHANISM wrong = {CKM_RSA_PKCS, nullptr, 0};
    check_rv(f->C_VerifySignatureInit(x.h, &wrong, pub3, data(sig), sig.size()), CKR_MECHANISM_INVALID,
             "another mechanism");
    check_rv(f->C_VerifySignatureInit(9999, &plain, pub3, data(sig), sig.size()), CKR_SESSION_HANDLE_INVALID,
             "an unknown session");
    check_rv(f->C_VerifySignatureInit(x.h, &plain, 0x77777, data(sig), sig.size()), CKR_KEY_HANDLE_INVALID,
             "an unknown key");
}

/* CKA_SEED is an attribute of the private key of the standard that the module never gives out */
static void test_secret_attribute_of_the_pair() {
    Fixture x;
    Rig &r = x.rig;
    x.login();
    const CK_OBJECT_HANDLE pub3 = one(find_class(r, x.h, CKO_PUBLIC_KEY, "release key"));
    const CK_OBJECT_HANDLE priv3 = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    CK_ATTRIBUTE sensitive_attr = attr(CKA_SEED, nullptr, 0);
    check_rv(r.f->C_GetAttributeValue(x.h, priv3, &sensitive_attr, 1), CKR_ATTRIBUTE_SENSITIVE,
             "CKA_SEED of the private key is sensitive");
    check(sensitive_attr.ulValueLen == CK_UNAVAILABLE_INFORMATION, "and its length is unavailable");
    check_rv(r.f->C_GetAttributeValue(x.h, pub3, &sensitive_attr, 1), CKR_ATTRIBUTE_TYPE_INVALID,
             "a public key has no CKA_SEED");
}

static void test_verify() {
    Fixture x;
    Rig &r = x.rig;
    const Bytes msg = {'v', 'e', 'r', 'i', 'f', 'y', ' ', 'm', 'e'};
    CK_MECHANISM plain = mech(nullptr);
    const CK_OBJECT_HANDLE bogus = (1ul << 16) | (9 << 1);
    check_rv(r.f->C_VerifyInit(x.h, &plain, bogus), CKR_KEY_HANDLE_INVALID, "no key is visible before the login");
    x.login();
    const CK_OBJECT_HANDLE pub3 = one(find_class(r, x.h, CKO_PUBLIC_KEY, "release key"));
    const CK_OBJECT_HANDLE priv3 = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    EVP_PKEY *key = x.key3.get();

    /* signatures that OpenSSL makes on its own, with its own context handling */
    Bytes plain_sig = openssl_sign(key, msg, {});
    test_verify_openssl_signature(x, msg, plain_sig, pub3, priv3, bogus);
    test_verify_contexts_and_damage(x, msg, plain_sig, pub3, priv3, bogus);
    test_verify_refusals(x, msg, plain_sig, pub3, priv3, bogus);
    test_verify_round_trip(x, msg, plain_sig, pub3, priv3, bogus);
}

/* ---- multi part signing and verifying (a deliberate extension, see objects.cpp) ---- */

static Bytes sign_in_parts(Rig &r, CK_SESSION_HANDLE h, CK_OBJECT_HANDLE key, const Bytes &msg, size_t step,
                           const Bytes &ctx, CK_RV *rv_out = nullptr) {
    CK_SIGN_ADDITIONAL_CONTEXT p = {CKH_HEDGE_PREFERRED, const_cast<uint8_t *>(ctx.empty() ? nullptr : ctx.data()),
                                    static_cast<CK_ULONG>(ctx.size())};
    CK_MECHANISM m = mech(&p);
    Bytes sig;
    CK_RV rv = r.f->C_SignInit(h, &m, key);
    for (size_t at = 0; rv == CKR_OK && at < msg.size(); at += step) {
        rv = r.f->C_SignUpdate(h, const_cast<uint8_t *>(msg.data()) + at, std::min(step, msg.size() - at));
    }
    if (rv == CKR_OK) {
        sig.resize(4627);
        CK_ULONG len = sig.size();
        rv = r.f->C_SignFinal(h, sig.data(), &len);
        sig.resize(rv == CKR_OK ? len : 0);
    }
    if (rv_out) {
        *rv_out = rv;
    }
    return sig;
}

static CK_RV verify_in_parts(Rig &r, CK_SESSION_HANDLE h, CK_OBJECT_HANDLE key, const Bytes &msg, const Bytes &sig,
                             size_t step, const Bytes &ctx) {
    CK_SIGN_ADDITIONAL_CONTEXT p = {CKH_HEDGE_PREFERRED, const_cast<uint8_t *>(ctx.empty() ? nullptr : ctx.data()),
                                    static_cast<CK_ULONG>(ctx.size())};
    CK_MECHANISM m = mech(&p);
    CK_RV rv = r.f->C_VerifyInit(h, &m, key);
    for (size_t at = 0; rv == CKR_OK && at < msg.size(); at += step) {
        rv = r.f->C_VerifyUpdate(h, const_cast<uint8_t *>(msg.data()) + at, std::min(step, msg.size() - at));
    }
    if (rv != CKR_OK) {
        return rv;
    }
    return r.f->C_VerifyFinal(h, const_cast<uint8_t *>(sig.data()), sig.size());
}

/* The keys and the message that the multi part tests work with. */
struct Parts {
    CK_OBJECT_HANDLE priv = 0, pub = 0;
    Bytes pk, msg, ctx;
};

static Parts prepare_parts(Fixture &x) {
    Rig &r = x.rig;
    x.login();
    Parts k;
    k.priv = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    k.pub = one(find_class(r, x.h, CKO_PUBLIC_KEY, "release key"));
    k.pk = x.unit->fake.slots[3].pk;
    k.msg.resize(5000);
    for (size_t i = 0; i < k.msg.size(); i++) {
        k.msg[i] = static_cast<uint8_t>(i * 37 + 11);
    }
    k.ctx = {'p', 'a', 'r', 't', 's'};
    return k;
}

/* Every way of cutting the message gives a signature that the library (OpenSSL, the whole message at once) accepts. */
static void multipart_cuts(Fixture &x, const Parts &k) {
    Rig &r = x.rig;
    const CK_OBJECT_HANDLE priv = k.priv, pub = k.pub;
    const Bytes &pk = k.pk, &msg = k.msg, &ctx = k.ctx;
    for (size_t step : {size_t(1), size_t(7), size_t(136), size_t(1024), size_t(5000)}) {
        for (const Bytes &c : {Bytes(), ctx}) {
            CK_RV rv = 0;
            const Bytes sig =
                    sign_in_parts(r, x.h, priv, step == 1 ? Bytes(msg.begin(), msg.begin() + 300) : msg, step, c, &rv);
            const Bytes &signed_msg = step == 1 ? Bytes(msg.begin(), msg.begin() + 300) : msg;
            const std::string name =
                    "parts of " + std::to_string(step) + (c.empty() ? " without a context" : " with a context");
            check_rv(rv, CKR_OK, "sign in " + name);
            check(sig.size() == 4627 && tectrosigner::verify(pk, signed_msg, sig, c),
                  "the signature of " + name + " verifies with OpenSSL for the whole message");
            check(!tectrosigner::verify(pk, signed_msg, sig, c.empty() ? Bytes{'x'} : Bytes()),
                  "...and not with another context");
            check_rv(verify_in_parts(r, x.h, pub, signed_msg, sig, step, c), CKR_OK,
                     "C_VerifyFinal accepts it, in " + name);
            /* the whole message in one call is the same operation */
            CK_SIGN_ADDITIONAL_CONTEXT p = {CKH_HEDGE_PREFERRED, const_cast<uint8_t *>(c.empty() ? nullptr : c.data()),
                                            static_cast<CK_ULONG>(c.size())};
            CK_MECHANISM m = mech(&p);
            r.f->C_VerifyInit(x.h, &m, pub);
            check_rv(r.f->C_Verify(x.h, const_cast<uint8_t *>(signed_msg.data()), signed_msg.size(),
                                   const_cast<uint8_t *>(sig.data()), sig.size()),
                     CKR_OK, "single part C_Verify accepts it too");
        }
    }
}

/* A signature made in one call verifies in parts. */
static void multipart_single_call(Fixture &x, const Parts &k) {
    Rig &r = x.rig;
    const CK_OBJECT_HANDLE priv = k.priv, pub = k.pub;
    Bytes msg = k.msg; /* the C interface takes a pointer to data that it does not change */
    {
        Bytes sig(4627);
        CK_ULONG len = sig.size();
        CK_MECHANISM plain = mech(nullptr);
        r.f->C_SignInit(x.h, &plain, priv);
        r.f->C_Sign(x.h, msg.data(), msg.size(), sig.data(), &len);
        check_rv(verify_in_parts(r, x.h, pub, msg, sig, 333, {}), CKR_OK,
                 "a signature of a single C_Sign verifies in parts");
    }
}

/* The empty message: init and final with no update. */
static void multipart_empty_message(Fixture &x, const Parts &k) {
    Rig &r = x.rig;
    const CK_OBJECT_HANDLE priv = k.priv, pub = k.pub;
    const Bytes &pk = k.pk, &msg = k.msg, &ctx = k.ctx;
    {
        CK_RV rv = 0;
        const Bytes sig = sign_in_parts(r, x.h, priv, Bytes(), 1, {}, &rv);
        check_rv(rv, CKR_OK, "sign with no update at all");
        check(tectrosigner::verify(pk, ByteView(), sig), "...it is the signature of the empty message");
        check_rv(verify_in_parts(r, x.h, pub, Bytes(), sig, 1, {}), CKR_OK,
                 "...and C_VerifyFinal with no update accepts it");
    }
}

/* A damaged or wrong signature. */
static void multipart_wrong_signatures(Fixture &x, const Parts &k) {
    Rig &r = x.rig;
    const CK_OBJECT_HANDLE priv = k.priv, pub = k.pub;
    const Bytes &pk = k.pk, &msg = k.msg, &ctx = k.ctx;
    {
        CK_RV rv = 0;
        Bytes sig = sign_in_parts(r, x.h, priv, msg, 1000, {}, &rv);
        Bytes other = msg;
        other[2500] ^= 1;
        check_rv(verify_in_parts(r, x.h, pub, other, sig, 1000, {}), CKR_SIGNATURE_INVALID,
                 "a changed byte in the middle of the message");
        Bytes damaged = sig;
        damaged[700] ^= 1;
        check_rv(verify_in_parts(r, x.h, pub, msg, damaged, 1000, {}), CKR_SIGNATURE_INVALID, "a damaged signature");
        check_rv(verify_in_parts(r, x.h, pub, msg, Bytes(sig.begin(), sig.end() - 1), 1000, {}),
                 CKR_SIGNATURE_LEN_RANGE, "a signature that is too short");
        check_rv(verify_in_parts(r, x.h, pub, msg, sig, 1000, Bytes{'z'}), CKR_SIGNATURE_INVALID, "another context");
        check_rv(r.f->C_VerifyFinal(x.h, sig.data(), sig.size()), CKR_OPERATION_NOT_INITIALIZED,
                 "the verification ended");
    }
}

/* The rules of the operation: what is refused when, and what an operation leaves behind. */
static void multipart_rules(Fixture &x, const Parts &k) {
    Rig &r = x.rig;
    const CK_OBJECT_HANDLE priv = k.priv, pub = k.pub;
    const Bytes &pk = k.pk, &msg = k.msg, &ctx = k.ctx;
    CK_MECHANISM plain = mech(nullptr);
    uint8_t byte = 'a';
    Bytes sig(4627);
    CK_ULONG len = 0;
    check_rv(r.f->C_SignUpdate(x.h, &byte, 1), CKR_OPERATION_NOT_INITIALIZED, "C_SignUpdate without C_SignInit");
    check_rv(r.f->C_SignFinal(x.h, sig.data(), &len), CKR_OPERATION_NOT_INITIALIZED, "C_SignFinal without C_SignInit");
    check_rv(r.f->C_VerifyUpdate(x.h, &byte, 1), CKR_OPERATION_NOT_INITIALIZED, "C_VerifyUpdate without C_VerifyInit");
    check_rv(r.f->C_VerifyFinal(x.h, sig.data(), sig.size()), CKR_OPERATION_NOT_INITIALIZED,
             "C_VerifyFinal without C_VerifyInit");
    check_rv(r.f->C_SignUpdate(9999, &byte, 1), CKR_SESSION_HANDLE_INVALID, "an unknown session");

    r.f->C_SignInit(x.h, &plain, priv);
    check_rv(r.f->C_SignUpdate(x.h, &byte, 1), CKR_OK, "C_SignUpdate");
    check_rv(r.f->C_Sign(x.h, &byte, 1, sig.data(), &(len = sig.size())), CKR_OPERATION_ACTIVE,
             "a single part C_Sign in the middle of a multi part operation");
    check_rv(r.f->C_SignUpdate(x.h, nullptr, 0), CKR_OK, "an empty part");
    len = 0;
    check_rv(r.f->C_SignFinal(x.h, nullptr, &len), CKR_OK, "the length of the signature");
    check(len == 4627, "it is 4627");
    len = 10;
    check_rv(r.f->C_SignFinal(x.h, sig.data(), &len), CKR_BUFFER_TOO_SMALL, "a buffer that is too small");
    const int frames = x.unit->fake.frames_opened;
    len = sig.size();
    check_rv(r.f->C_SignFinal(x.h, sig.data(), &len), CKR_OK,
             "the operation was not ended by those, C_SignFinal works");
    check(x.unit->fake.frames_opened == frames + 2,
          "C_SignFinal asked the device twice (the key, and the signature of mu), nothing else");
    check(tectrosigner::verify(pk, ByteView(&byte, 1), sig), "the signature is that of the one byte");
    check_rv(r.f->C_SignFinal(x.h, sig.data(), &len), CKR_OPERATION_NOT_INITIALIZED, "it ended");

    r.f->C_SignInit(x.h, &plain, priv);
    check_rv(r.f->C_SignUpdate(x.h, nullptr, 5), CKR_ARGUMENTS_BAD, "a part that is NULL with a length");
    check_rv(r.f->C_SignUpdate(x.h, &byte, 1), CKR_OPERATION_NOT_INITIALIZED, "that ended the operation");

    r.f->C_VerifyInit(x.h, &plain, pub);
    check_rv(r.f->C_VerifyUpdate(x.h, &byte, 1), CKR_OK, "C_VerifyUpdate");
    check_rv(r.f->C_Verify(x.h, &byte, 1, sig.data(), sig.size()), CKR_OPERATION_ACTIVE,
             "a single part C_Verify in the middle of a multi part one");
    check_rv(r.f->C_VerifyUpdate(x.h, nullptr, 3), CKR_ARGUMENTS_BAD, "a verify part that is NULL with a length");
    check_rv(r.f->C_VerifyFinal(x.h, sig.data(), sig.size()), CKR_OPERATION_NOT_INITIALIZED,
             "that ended the verification");

    r.f->C_SignInit(x.h, &plain, priv);
    r.f->C_SignUpdate(x.h, &byte, 1);
    check_rv(r.f->C_SessionCancel(x.h, CKF_SIGN), CKR_OK, "C_SessionCancel ends a multi part signature");
    check_rv(r.f->C_SignFinal(x.h, sig.data(), &len), CKR_OPERATION_NOT_INITIALIZED, "so there is nothing to finish");
}

/* What can go wrong between the parts. */
static void multipart_between_parts(Fixture &x, const Parts &k) {
    Rig &r = x.rig;
    const CK_OBJECT_HANDLE priv = k.priv, pub = k.pub;
    const Bytes &pk = k.pk, &msg = k.msg, &ctx = k.ctx;
    CK_MECHANISM plain = mech(nullptr);
    uint8_t byte = 'a';
    Bytes sig(4627);
    CK_ULONG len = 0;
    r.f->C_SignInit(x.h, &plain, priv);
    r.f->C_SignUpdate(x.h, &byte, 1);
    add_key(*x.unit, 3, "release key", 1700000000); /* the key of the slot is another one now */
    len = sig.size();
    check_rv(r.f->C_SignFinal(x.h, sig.data(), &len), CKR_KEY_HANDLE_INVALID,
             "the key in the slot changed while the parts came");
    find(r, x.h, {});
    const CK_OBJECT_HANDLE priv2 = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));

    r.f->C_SignInit(x.h, &plain, priv2);
    r.f->C_SignUpdate(x.h, &byte, 1);
    x.unit->fake.corrupt_signature = true;
    std::fill(sig.begin(), sig.end(), 0);
    len = sig.size();
    check_rv(r.f->C_SignFinal(x.h, sig.data(), &len), CKR_DEVICE_ERROR, "a signature that does not verify");
    check(std::all_of(sig.begin(), sig.end(), [](uint8_t c) { return c == 0; }), "nothing was written to the buffer");
    x.unit->fake.corrupt_signature = false;

    r.f->C_SignInit(x.h, &plain, priv2);
    r.f->C_SignUpdate(x.h, &byte, 1);
    r.f->C_Logout(x.h);
    check_rv(r.f->C_SignFinal(x.h, sig.data(), &len), CKR_USER_NOT_LOGGED_IN, "the login ended while the parts came");
    x.login();
    const CK_OBJECT_HANDLE priv3 = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    r.f->C_SignInit(x.h, &plain, priv3);
    r.f->C_Logout(x.h);
    check_rv(r.f->C_SignUpdate(x.h, &byte, 1), CKR_USER_NOT_LOGGED_IN, "and a part after the login ended");
    x.login();

    const CK_OBJECT_HANDLE priv4 = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    r.f->C_SignInit(x.h, &plain, priv4);
    r.f->C_SignUpdate(x.h, &byte, 1);
    x.unit->broken = true;
    check_rv(r.f->C_SignFinal(x.h, sig.data(), &len), CKR_DEVICE_REMOVED, "the cable is pulled before the signature");
    x.unit->broken = false;
}

static void test_multipart() {
    Fixture x;
    const Parts k = prepare_parts(x);
    multipart_cuts(x, k);
    multipart_single_call(x, k);
    multipart_empty_message(x, k);
    multipart_wrong_signatures(x, k);
    multipart_rules(x, k);
    multipart_between_parts(x, k);
}

static void test_multipart_large() {
    Fixture x;
    Rig &r = x.rig;
    x.login();
    const CK_OBJECT_HANDLE priv = one(find_class(r, x.h, CKO_PRIVATE_KEY, "release key"));
    const CK_OBJECT_HANDLE pub = one(find_class(r, x.h, CKO_PUBLIC_KEY, "release key"));
    const Bytes pk = x.unit->fake.slots[3].pk;

    /* 20 MiB in parts of 64 KiB. The device is asked twice for all of it, and the module does not keep the message. */
    const size_t total = 20u * 1024 * 1024, part = 64 * 1024;
    Bytes block(part);
    for (size_t i = 0; i < part; i++) {
        block[i] = static_cast<uint8_t>(i * 7 + 3);
    }
    CK_MECHANISM plain = mech(nullptr);
    const int before = x.unit->fake.frames_opened;
    check_rv(r.f->C_SignInit(x.h, &plain, priv), CKR_OK, "C_SignInit for a large message");
    for (size_t at = 0; at < total; at += part) {
        const CK_RV rv = r.f->C_SignUpdate(x.h, block.data(), block.size());
        if (rv != CKR_OK) {
            check_rv(rv, CKR_OK, "a part of the large message");
            break;
        }
    }
    check(x.unit->fake.frames_opened == before, "320 parts of 64 KiB and the device was not asked at all");
    Bytes sig(4627);
    CK_ULONG len = sig.size();
    check_rv(r.f->C_SignFinal(x.h, sig.data(), &len), CKR_OK, "C_SignFinal of 20 MiB");
    check(x.unit->fake.frames_opened == before + 2, "...and then twice");

    /* the same 20 MiB in one piece for OpenSSL, the independent check */
    Bytes whole;
    whole.reserve(total);
    for (size_t at = 0; at < total; at += part) {
        whole.insert(whole.end(), block.begin(), block.end());
    }
    check(tectrosigner::verify(pk, whole, sig), "OpenSSL verifies the signature for the whole 20 MiB");
    check_rv(r.f->C_VerifyInit(x.h, &plain, pub), CKR_OK, "C_VerifyInit for a large message");
    for (size_t at = 0; at < total; at += part) {
        r.f->C_VerifyUpdate(x.h, block.data(), block.size());
    }
    check_rv(r.f->C_VerifyFinal(x.h, sig.data(), sig.size()), CKR_OK, "C_VerifyFinal accepts it");
}

static void test_threads() {
    Rig r(2);
    Unit &a = *r.world.units[0], &b = *r.world.units[1];
    add_key(a, 1, "a", 1);
    add_key(b, 1, "b", 2);
    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 6; t++) {
        Unit &u = t % 3 == 2 ? b : a;
        threads.emplace_back([&, t] {
            CK_SESSION_HANDLE h = r.open(r.slot_of(u));
            /* the login belongs to the token, so the thread that is second finds it done */
            const CK_RV login = h ? r.login(h, kUser) : CKR_GENERAL_ERROR;
            if (login != CKR_OK && login != CKR_USER_ALREADY_LOGGED_IN) {
                failures++;
                return;
            }
            CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
            CK_ATTRIBUTE t1 = attr(CKA_CLASS, &cls, sizeof cls);
            if (r.f->C_FindObjectsInit(h, &t1, 1) != CKR_OK) {
                failures++;
                return;
            }
            CK_OBJECT_HANDLE key = 0;
            CK_ULONG n = 0;
            r.f->C_FindObjects(h, &key, 1, &n);
            r.f->C_FindObjectsFinal(h);
            if (n != 1) {
                failures++;
                return;
            }
            for (int i = 0; i < 4; i++) {
                const Bytes msg = {static_cast<uint8_t>(t), static_cast<uint8_t>(i), 'x'};
                CK_MECHANISM m = mech(nullptr);
                Bytes sig(4627);
                CK_ULONG len = sig.size();
                if (r.f->C_SignInit(h, &m, key) != CKR_OK) {
                    failures++;
                    continue;
                }
                if (r.f->C_Sign(h, const_cast<uint8_t *>(msg.data()), msg.size(), sig.data(), &len) != CKR_OK) {
                    failures++;
                    continue;
                }
                if (!tectrosigner::verify(u.fake.slots[1].pk, msg, sig)) {
                    failures++;
                }
            }
            r.f->C_CloseSession(h);
        });
    }
    for (std::thread &t : threads) {
        t.join();
    }
    check(failures == 0, "six threads sign on two tokens, every signature verifies");
}

int main() {
    test_nothing_before_login();
    test_find_and_attributes();
    test_search_templates();
    test_object_changes_and_logout();
    test_handle_of_another_token();
    test_sign();
    test_sign_failures();
    test_login_lost_after_retry();
    test_verify();
    test_verify_signature_functions();
    test_secret_attribute_of_the_pair();
    test_multipart();
    test_multipart_large();
    test_threads();
    return summary("pkcs11 objects, signing and verifying");
}
