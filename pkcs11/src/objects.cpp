/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/* The key objects of a token, and signing and verifying with them. Multi part signing and verifying is an extension of
 * the standard, see docs/pkcs11-reference.md. */

#include <algorithm>
#include <cstring>

#include "module.h"
#include "crypto/crypto.h"
#include "tectrosigner/verify.h"

namespace tectrosigner {
namespace pkcs11 {
namespace {

constexpr CK_ULONG kSignatureBytes = crypto::kMlDsa87SignatureBytes;
const CK_ULONG kUnavailable = CK_UNAVAILABLE_INFORMATION;

/* ---- the handle of an object ----
 * The token number, then the slot, then one bit for private (1) or public (0). It stays the same while the key stays in
 * its slot. */

CK_OBJECT_HANDLE make_handle(CK_SLOT_ID token, int slot, bool is_private) {
    return (static_cast<CK_OBJECT_HANDLE>(token) << 16) | (static_cast<CK_OBJECT_HANDLE>(slot) << 1) |
           (is_private ? 1u : 0u);
}

bool split_handle(CK_OBJECT_HANDLE h, CK_SLOT_ID &token, int &slot, bool &is_private) {
    if ((h & 0xFFC0u) != 0) {
        return false; /* bits that no handle uses */
    }
    token = static_cast<CK_SLOT_ID>(h >> 16);
    slot = static_cast<int>((h >> 1) & 0x1F);
    is_private = (h & 1u) != 0;
    return token != 0;
}

/* ---- the attributes ---- */

Bytes b(CK_BBOOL v) {
    return Bytes{v};
}

Bytes ul(CK_ULONG v) {
    Bytes out(sizeof v);
    std::memcpy(out.data(), &v, sizeof v);
    return out;
}

Bytes text(const std::string &s) {
    return Bytes(s.begin(), s.end());
}

std::string hex(const uint8_t *p, size_t n) {
    static const char *digits = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < n; i++) {
        out.push_back(digits[p[i] >> 4]);
        out.push_back(digits[p[i] & 15]);
    }
    return out;
}

/* The SubjectPublicKeyInfo of an ML-DSA-87 public key (OID 2.16.840.1.101.3.4.3.19, no parameters). */
Bytes make_public_key_info(const Bytes &pk) {
    static const uint8_t head[] = {
            0x30, 0x82, 0x0A, 0x32,                                     /* SEQUENCE, 2610 bytes */
            0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, /* AlgorithmIdentifier */
            0x04, 0x03, 0x13, 0x03, 0x82, 0x0A, 0x21, 0x00};            /* BIT STRING, 2593 bytes, no unused bits */
    Bytes out(head, head + sizeof head);
    out.insert(out.end(), pk.begin(), pk.end());
    return out;
}

/* The types that an object has, in the order of C_GetObjectSize. attribute() decides which of them are secret. */
const CK_ATTRIBUTE_TYPE kCommon[] = {CKA_CLASS,
                                     CKA_TOKEN,
                                     CKA_PRIVATE,
                                     CKA_MODIFIABLE,
                                     CKA_LABEL,
                                     CKA_COPYABLE,
                                     CKA_DESTROYABLE,
                                     CKA_UNIQUE_ID,
                                     CKA_KEY_TYPE,
                                     CKA_ID,
                                     CKA_START_DATE,
                                     CKA_END_DATE,
                                     CKA_DERIVE,
                                     CKA_LOCAL,
                                     CKA_KEY_GEN_MECHANISM,
                                     CKA_ALLOWED_MECHANISMS,
                                     CKA_SUBJECT,
                                     CKA_PUBLIC_KEY_INFO,
                                     CKA_PARAMETER_SET};
const CK_ATTRIBUTE_TYPE kPublicOnly[] = {CKA_ENCRYPT, CKA_VERIFY, CKA_VERIFY_RECOVER, CKA_WRAP, CKA_TRUSTED, CKA_VALUE};
const CK_ATTRIBUTE_TYPE kPrivateOnly[] = {CKA_SENSITIVE,
                                          CKA_DECRYPT,
                                          CKA_SIGN,
                                          CKA_SIGN_RECOVER,
                                          CKA_UNWRAP,
                                          CKA_EXTRACTABLE,
                                          CKA_ALWAYS_SENSITIVE,
                                          CKA_NEVER_EXTRACTABLE,
                                          CKA_WRAP_WITH_TRUSTED,
                                          CKA_ALWAYS_AUTHENTICATE,
                                          CKA_SEED,
                                          CKA_VALUE};

enum class Presence { Absent, Sensitive, Value };

/* The attributes that both objects of a key have. Returns false for any other type. */
bool common_attribute(const KeyObject &k, bool is_private, CK_ATTRIBUTE_TYPE type, Bytes &value) {
    switch (type) {
        case CKA_CLASS:
            value = ul(is_private ? CKO_PRIVATE_KEY : CKO_PUBLIC_KEY);
            return true;
        case CKA_TOKEN:
            value = b(CK_TRUE);
            return true;
        case CKA_PRIVATE:
            value = b(is_private ? CK_TRUE : CK_FALSE);
            return true;
        case CKA_MODIFIABLE:
        case CKA_COPYABLE:
        case CKA_DESTROYABLE:
        case CKA_DERIVE:
            value = b(CK_FALSE);
            return true;
        case CKA_LABEL:
            value = text(k.label);
            return true;
        case CKA_UNIQUE_ID:
            value = text(k.unique_id);
            return true;
        case CKA_KEY_TYPE:
            value = ul(CKK_ML_DSA);
            return true;
        case CKA_ID:
            value = Bytes{static_cast<uint8_t>(k.slot)};
            return true;
        case CKA_START_DATE:
        case CKA_END_DATE:
        case CKA_SUBJECT:
            value.clear();
            return true;
        case CKA_LOCAL:
            value = b(CK_TRUE);
            return true;
        case CKA_KEY_GEN_MECHANISM:
            value = ul(CKM_ML_DSA_KEY_PAIR_GEN);
            return true;
        case CKA_ALLOWED_MECHANISMS:
            value = ul(CKM_ML_DSA);
            return true;
        case CKA_PUBLIC_KEY_INFO:
            value = k.public_key_info;
            return true;
        case CKA_PARAMETER_SET:
            value = ul(CKP_ML_DSA_87);
            return true;
        default:
            return false;
    }
}

/* The attributes of the private key object. */
Presence private_attribute(CK_ATTRIBUTE_TYPE type, Bytes &value) {
    switch (type) {
        case CKA_SENSITIVE:
        case CKA_SIGN:
        case CKA_ALWAYS_SENSITIVE:
        case CKA_NEVER_EXTRACTABLE:
            value = b(CK_TRUE);
            return Presence::Value;
        case CKA_DECRYPT:
        case CKA_SIGN_RECOVER:
        case CKA_UNWRAP:
        case CKA_EXTRACTABLE:
        case CKA_WRAP_WITH_TRUSTED:
        case CKA_ALWAYS_AUTHENTICATE:
            value = b(CK_FALSE);
            return Presence::Value;
        case CKA_SEED: /* an attribute of the standard that the device never gives out */
        case CKA_VALUE:
            return Presence::Sensitive;
        default:
            return Presence::Absent;
    }
}

/* The attributes of the public key object. */
Presence public_attribute(const KeyObject &k, CK_ATTRIBUTE_TYPE type, Bytes &value) {
    switch (type) {
        case CKA_VERIFY:
            value = b(CK_TRUE);
            return Presence::Value;
        case CKA_ENCRYPT:
        case CKA_VERIFY_RECOVER:
        case CKA_WRAP:
        case CKA_TRUSTED:
            value = b(CK_FALSE);
            return Presence::Value;
        case CKA_VALUE:
            value = k.public_key;
            return Presence::Value;
        default:
            return Presence::Absent;
    }
}

/* One attribute of one object. */
Presence attribute(const KeyObject &k, bool is_private, CK_ATTRIBUTE_TYPE type, Bytes &value) {
    if (common_attribute(k, is_private, type, value)) {
        return Presence::Value;
    }
    return is_private ? private_attribute(type, value) : public_attribute(k, type, value);
}

template <size_t N>
void each_type(bool is_private, const CK_ATTRIBUTE_TYPE (&own)[N], const std::function<void(CK_ATTRIBUTE_TYPE)> &f) {
    (void)is_private;
    for (CK_ATTRIBUTE_TYPE t : kCommon) {
        f(t);
    }
    for (CK_ATTRIBUTE_TYPE t : own) {
        f(t);
    }
}

/* the parameter of CKM_ML_DSA. Returns CKR_OK and the context, or the reason it is refused. */
CK_RV read_mechanism(const CK_MECHANISM *m, bool signing, Bytes &context) {
    context.clear();
    if (!m) {
        return CKR_ARGUMENTS_BAD;
    }
    if (m->mechanism != CKM_ML_DSA) {
        return CKR_MECHANISM_INVALID;
    }
    if (!m->pParameter) {
        return m->ulParameterLen == 0 ? CKR_OK : CKR_MECHANISM_PARAM_INVALID;
    }
    if (m->ulParameterLen != sizeof(CK_SIGN_ADDITIONAL_CONTEXT)) {
        return CKR_MECHANISM_PARAM_INVALID;
    }
    CK_SIGN_ADDITIONAL_CONTEXT p;
    std::memcpy(&p, m->pParameter, sizeof p); /* the structure may not be aligned (it is packed on Windows) */
    if (signing) {
        /* the device signs hedged. A deterministic signature cannot be made, so asking for one is refused. */
        if (p.hedgeVariant != CKH_HEDGE_PREFERRED && p.hedgeVariant != CKH_HEDGE_REQUIRED) {
            return CKR_MECHANISM_PARAM_INVALID;
        }
    }
    if (p.ulContextLen > crypto::kMlDsaMaxContextBytes) {
        return CKR_MECHANISM_PARAM_INVALID;
    }
    if (p.ulContextLen > 0 && !p.pContext) {
        return CKR_MECHANISM_PARAM_INVALID;
    }
    if (p.ulContextLen > 0) {
        context.assign(p.pContext, p.pContext + p.ulContextLen);
    }
    return CKR_OK;
}

/* The device reports a slot that is empty or damaged: the object that stood for it is out of date. */
bool slot_is_gone(const Error &e) {
    return e.kind() == ErrorKind::DeviceStatus && (e.status() == 38 || e.status() == 40);
}

void drop_object(Token &t, int slot) {
    std::lock_guard<std::mutex> lock(t.obj_mu);
    t.objects.erase(slot);
}

/* A length query, or a buffer that is too small, is answered and leaves the operation as it is. */
bool buffer_answered(CK_BYTE_PTR buffer, CK_ULONG_PTR length, CK_RV &rv) {
    if (!buffer) {
        *length = kSignatureBytes;
        rv = CKR_OK;
        return true;
    }
    if (*length < kSignatureBytes) {
        *length = kSignatureBytes;
        rv = CKR_BUFFER_TOO_SMALL;
        return true;
    }
    return false;
}

/* The key object of a slot that the device lists. */
KeyObject read_key(Device &d, const SlotInfo &info) {
    KeyObject k;
    k.slot = info.slot;
    k.label = info.label;
    k.created = info.created_unix_seconds;
    k.public_key = d.public_key(info.slot);
    const auto digest = crypto::sha256(k.public_key);
    k.unique_id = hex(digest.data(), digest.size());
    k.public_key_info = make_public_key_info(k.public_key);
    return k;
}

/* The keys of the device. A slot with the same label and creation time as before keeps its public key. */
std::map<int, KeyObject> read_keys(Device &d, const std::map<int, KeyObject> &old) {
    std::map<int, KeyObject> fresh;
    for (const SlotInfo &info : d.list_slots()) {
        if (info.state != SlotState::Active) {
            continue; /* empty and damaged slots show nothing */
        }
        auto known = old.find(info.slot);
        if (known != old.end() && known->second.label == info.label &&
            known->second.created == info.created_unix_seconds) {
            fresh[info.slot] = known->second;
        } else {
            fresh[info.slot] = read_key(d, info);
        }
    }
    return fresh;
}

bool template_valid(CK_ATTRIBUTE_PTR templ, CK_ULONG count) {
    if (count > 0 && !templ) {
        return false;
    }
    for (CK_ULONG i = 0; i < count; i++) {
        if (!templ[i].pValue && templ[i].ulValueLen > 0) {
            return false;
        }
    }
    return true;
}

/* An attribute that the object does not have, or that is secret, matches nothing. */
bool matches(const KeyObject &k, bool is_private, CK_ATTRIBUTE_PTR templ, CK_ULONG count) {
    for (CK_ULONG i = 0; i < count; i++) {
        Bytes value;
        if (attribute(k, is_private, templ[i].type, value) != Presence::Value) {
            return false;
        }
        if (value.size() != templ[i].ulValueLen) {
            return false;
        }
        if (!value.empty() && std::memcmp(value.data(), templ[i].pValue, value.size()) != 0) {
            return false;
        }
    }
    return true;
}

/* The handles of the objects that match, the private one of a slot before the public one. */
FindOperation match_objects(Token &t, CK_ATTRIBUTE_PTR templ, CK_ULONG count) {
    FindOperation op;
    if (!t.logged_in.load()) {
        return op;
    }
    std::lock_guard<std::mutex> lock(t.obj_mu);
    for (const auto &entry : t.objects) {
        for (bool is_private : {true, false}) {
            if (matches(entry.second, is_private, templ, count)) {
                op.found.push_back(make_handle(t.id, entry.first, is_private));
            }
        }
    }
    return op;
}

}  // namespace

/* ---- finding the objects ---- */

bool Module::lookup_object(const Session &s, CK_OBJECT_HANDLE handle, KeyObject &out, bool &is_private) {
    CK_SLOT_ID token = 0;
    int slot = 0;
    if (!split_handle(handle, token, slot, is_private)) {
        return false;
    }
    Token &t = *s.token;
    if (token != t.id || !t.logged_in.load()) {
        return false;
    }
    std::lock_guard<std::mutex> lock(t.obj_mu);
    auto it = t.objects.find(slot);
    if (it == t.objects.end()) {
        return false;
    }
    out = it->second;
    return true;
}

/* The first two steps of every call that works on a session: find it, and see that its device is still there. */
CK_RV Module::use_session(CK_SESSION_HANDLE h, std::shared_ptr<Session> &s) {
    s = find_session(h);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    return session_state(*s);
}

/* The start of a call that ends an operation (sign, sign_final, verify, verify_final): finds the session, checks it and
 * takes the operation out of it. check looks at the operation and the arguments and says what to do with the operation:
 * take it, leave it as it is, or end it, with the result of the call in its second argument. Returns true when the
 * operation was taken. Otherwise rv is the result of the call. */
template <typename Op, typename Check>
bool Module::begin_call(CK_SESSION_HANDLE h, std::shared_ptr<Session> &s, std::optional<Op> Session::*member, Op &op,
                        CK_RV &rv, Check check) {
    rv = use_session(h, s);
    if (rv != CKR_OK) {
        return false;
    }
    std::lock_guard<std::mutex> lock(s->op_mu);
    std::optional<Op> &current = (*s).*member;
    if (!current) {
        rv = CKR_OPERATION_NOT_INITIALIZED;
        return false;
    }
    switch (check(*current, rv)) {
        case Take::Keep:
            return false;
        case Take::Drop:
            current.reset();
            return false;
        case Take::Yes:
            break;
    }
    op = std::move(*current);
    current.reset();
    rv = CKR_OK;
    return true;
}

/* Reads the keys of the device again, so that a search sees the slots as they are now. */
CK_RV Module::refresh_objects(const std::shared_ptr<Session> &s) {
    return use_device(s, [&](Device &d, Token &tok) -> CK_RV {
        if (!tok.logged_in.load()) {
            return CKR_OK;
        }
        std::map<int, KeyObject> old;
        {
            std::lock_guard<std::mutex> lock(tok.obj_mu);
            old = tok.objects;
        }
        std::map<int, KeyObject> fresh = read_keys(d, old);
        std::lock_guard<std::mutex> lock(tok.obj_mu);
        tok.objects = std::move(fresh);
        return CKR_OK;
    });
}

CK_RV Module::find_objects_init(CK_SESSION_HANDLE h, CK_ATTRIBUTE_PTR templ_ptr, CK_ULONG count) {
    std::shared_ptr<Session> s = find_session(h);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (!template_valid(templ_ptr, count)) {
        return CKR_ARGUMENTS_BAD;
    }
    const CK_RV state = session_state(*s);
    if (state != CKR_OK) {
        return state;
    }
    {
        std::lock_guard<std::mutex> lock(s->op_mu);
        if (s->find) {
            return CKR_OPERATION_ACTIVE;
        }
    }
    Token &t = *s->token;
    if (t.logged_in.load()) {
        const CK_RV rv = refresh_objects(s);
        if (rv != CKR_OK) {
            return rv;
        }
    }
    FindOperation op = match_objects(t, templ_ptr, count);
    std::lock_guard<std::mutex> lock(s->op_mu);
    if (s->find) {
        return CKR_OPERATION_ACTIVE;
    }
    s->find = std::move(op);
    return CKR_OK;
}

CK_RV Module::find_objects(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE_PTR out, CK_ULONG max, CK_ULONG_PTR found) {
    std::shared_ptr<Session> s = find_session(h);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (!found || (!out && max > 0)) {
        return CKR_ARGUMENTS_BAD;
    }
    const CK_RV state = session_state(*s);
    if (state != CKR_OK) {
        return state;
    }
    std::lock_guard<std::mutex> lock(s->op_mu);
    if (!s->find) {
        return CKR_OPERATION_NOT_INITIALIZED;
    }
    FindOperation &op = *s->find;
    CK_ULONG n = 0;
    while (n < max && op.next < op.found.size()) {
        out[n++] = op.found[op.next++];
    }
    *found = n;
    return CKR_OK;
}

CK_RV Module::find_objects_final(CK_SESSION_HANDLE h) {
    std::shared_ptr<Session> s;
    const CK_RV state = use_session(h, s);
    if (state != CKR_OK) {
        return state;
    }
    std::lock_guard<std::mutex> lock(s->op_mu);
    if (!s->find) {
        return CKR_OPERATION_NOT_INITIALIZED;
    }
    s->find.reset();
    return CKR_OK;
}

/* ---- reading the attributes ---- */

CK_RV Module::get_attribute_value(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE object, CK_ATTRIBUTE_PTR values,
                                  CK_ULONG count) {
    std::shared_ptr<Session> s = find_session(h);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (count > 0 && !values) {
        return CKR_ARGUMENTS_BAD;
    }
    const CK_RV state = session_state(*s);
    if (state != CKR_OK) {
        return state;
    }
    KeyObject k;
    bool is_private = false;
    if (!lookup_object(*s, object, k, is_private)) {
        return CKR_OBJECT_HANDLE_INVALID;
    }

    bool sensitive = false, invalid = false, too_small = false;
    for (CK_ULONG i = 0; i < count; i++) {
        CK_ATTRIBUTE &a = values[i];
        Bytes value;
        switch (attribute(k, is_private, a.type, value)) {
            case Presence::Absent:
                a.ulValueLen = kUnavailable;
                invalid = true;
                break;
            case Presence::Sensitive:
                a.ulValueLen = kUnavailable;
                sensitive = true;
                break;
            case Presence::Value:
                if (!a.pValue) {
                    a.ulValueLen = value.size();
                } else if (a.ulValueLen < value.size()) {
                    a.ulValueLen = kUnavailable;
                    too_small = true;
                } else {
                    if (!value.empty()) {
                        std::memcpy(a.pValue, value.data(), value.size());
                    }
                    a.ulValueLen = value.size();
                }
                break;
        }
    }
    /* the order of the spec: a secret attribute, then an unknown one, then a buffer that is too small */
    if (sensitive) {
        return CKR_ATTRIBUTE_SENSITIVE;
    }
    if (invalid) {
        return CKR_ATTRIBUTE_TYPE_INVALID;
    }
    if (too_small) {
        return CKR_BUFFER_TOO_SMALL;
    }
    return CKR_OK;
}

CK_RV Module::get_object_size(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE object, CK_ULONG_PTR size) {
    std::shared_ptr<Session> s = find_session(h);
    if (!s) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (!size) {
        return CKR_ARGUMENTS_BAD;
    }
    const CK_RV state = session_state(*s);
    if (state != CKR_OK) {
        return state;
    }
    KeyObject k;
    bool is_private = false;
    if (!lookup_object(*s, object, k, is_private)) {
        return CKR_OBJECT_HANDLE_INVALID;
    }
    CK_ULONG total = 0;
    auto add = [&](CK_ATTRIBUTE_TYPE type) {
        Bytes v;
        if (attribute(k, is_private, type, v) == Presence::Value) {
            total += v.size();
        }
    };
    if (is_private) {
        each_type(true, kPrivateOnly, add);
    } else {
        each_type(false, kPublicOnly, add);
    }
    *size = total;
    return CKR_OK;
}

/* ---- signing ---- */

CK_RV Module::sign_init(CK_SESSION_HANDLE h, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key) {
    std::shared_ptr<Session> s;
    const CK_RV state = use_session(h, s);
    if (state != CKR_OK) {
        return state;
    }
    {
        std::lock_guard<std::mutex> lock(s->op_mu);
        if (s->sign) {
            return CKR_OPERATION_ACTIVE;
        }
    }
    Bytes context;
    CK_RV rv = read_mechanism(mechanism, true, context);
    if (rv != CKR_OK) {
        return rv;
    }
    Token &t = *s->token;
    if (!t.logged_in.load()) {
        return CKR_USER_NOT_LOGGED_IN;
    }
    KeyObject k;
    bool is_private = false;
    const uint64_t epoch = t.login_epoch.load();
    if (!lookup_object(*s, key, k, is_private)) {
        return CKR_KEY_HANDLE_INVALID;
    }
    if (!is_private) {
        return CKR_KEY_TYPE_INCONSISTENT; /* a public key does not sign */
    }

    SignOperation op;
    op.slot = k.slot;
    op.public_key = k.public_key;
    op.context = std::move(context);
    op.epoch = epoch;
    std::lock_guard<std::mutex> lock(s->op_mu);
    if (s->sign) {
        return CKR_OPERATION_ACTIVE;
    }
    s->sign = std::move(op);
    return CKR_OK;
}

CK_RV Module::sign(CK_SESSION_HANDLE h, CK_BYTE_PTR data, CK_ULONG data_len, CK_BYTE_PTR signature,
                   CK_ULONG_PTR signature_len) {
    std::shared_ptr<Session> s;
    SignOperation op;
    CK_RV rv = CKR_OK;
    const bool taken = begin_call(h, s, &Session::sign, op, rv, [&](SignOperation &current, CK_RV &why) {
        if (current.hasher) { /* a multi part operation is under way, it ends with C_SignFinal */
            why = CKR_OPERATION_ACTIVE;
            return Take::Keep;
        }
        if (!signature_len || (!data && data_len > 0)) {
            why = CKR_ARGUMENTS_BAD;
            return Take::Drop;
        }
        return buffer_answered(signature, signature_len, why) ? Take::Keep : Take::Yes;
    });
    if (!taken) {
        return rv;
    }

    Token &t = *s->token;
    if (!t.logged_in.load() || t.login_epoch.load() != op.epoch) {
        return CKR_USER_NOT_LOGGED_IN;
    }

    const ByteView message(data, static_cast<size_t>(data_len));
    return use_device(s, [&](Device &d, Token &tok) -> CK_RV {
        SignResult r;
        try {
            r = d.sign(op.slot, message, op.context);
        } catch (const BadSignatureError &) {
            log_line("the signature of the device did not verify, it was not returned");
            return CKR_DEVICE_ERROR;
        } catch (const Error &e) {
            if (slot_is_gone(e)) {
                drop_object(tok, op.slot);
            }
            throw;
        }
        /* the key in the slot must still be the one that the application chose */
        if (r.public_key != op.public_key) {
            drop_object(tok, op.slot); /* the object is out of date, the next search reads the key again */
            return CKR_KEY_HANDLE_INVALID;
        }
        if (r.signature.size() != kSignatureBytes) {
            return CKR_DEVICE_ERROR;
        }
        std::memcpy(signature, r.signature.data(), r.signature.size());
        *signature_len = r.signature.size();
        return CKR_OK;
    });
}

CK_RV Module::sign_update(CK_SESSION_HANDLE h, CK_BYTE_PTR part, CK_ULONG part_len) {
    std::shared_ptr<Session> s;
    const CK_RV state = use_session(h, s);
    if (state != CKR_OK) {
        return state;
    }
    Token &t = *s->token;
    std::lock_guard<std::mutex> lock(s->op_mu);
    if (!s->sign) {
        return CKR_OPERATION_NOT_INITIALIZED;
    }
    SignOperation &op = *s->sign;
    if (!part && part_len > 0) {
        s->sign.reset();
        return CKR_ARGUMENTS_BAD;
    }
    if (!t.logged_in.load() || t.login_epoch.load() != op.epoch) {
        s->sign.reset();
        return CKR_USER_NOT_LOGGED_IN;
    }
    try {
        if (!op.hasher) {
            op.hasher.reset(new MuHasher(op.public_key, op.context));
        }
        op.hasher->update(ByteView(part, static_cast<size_t>(part_len)));
    } catch (...) {
        s->sign.reset();
        throw;
    }
    return CKR_OK;
}

CK_RV Module::sign_final(CK_SESSION_HANDLE h, CK_BYTE_PTR signature, CK_ULONG_PTR signature_len) {
    std::shared_ptr<Session> s;
    SignOperation op;
    CK_RV rv = CKR_OK;
    const bool taken = begin_call(h, s, &Session::sign, op, rv, [&](SignOperation &, CK_RV &why) {
        if (!signature_len) {
            why = CKR_ARGUMENTS_BAD;
            return Take::Drop;
        }
        return buffer_answered(signature, signature_len, why) ? Take::Keep : Take::Yes;
    });
    if (!taken) {
        return rv;
    }

    Token &t = *s->token;
    if (!t.logged_in.load() || t.login_epoch.load() != op.epoch) {
        return CKR_USER_NOT_LOGGED_IN;
    }
    if (!op.hasher) {
        op.hasher.reset(new MuHasher(op.public_key, op.context)); /* no C_SignUpdate: the empty message */
    }
    const std::array<uint8_t, kMuBytes> mu = op.hasher->finish();

    return use_device(s, [&](Device &d, Token &tok) -> CK_RV {
        /* the key in the slot must still be the one that the application chose, and so the one that mu was made with */
        Bytes now;
        try {
            now = d.public_key(op.slot);
        } catch (const Error &e) {
            if (slot_is_gone(e)) {
                drop_object(tok, op.slot);
            }
            throw;
        }
        if (now != op.public_key) {
            drop_object(tok, op.slot);
            return CKR_KEY_HANDLE_INVALID;
        }
        const Bytes sig = d.sign_mu(op.slot, ByteView(mu));
        if (!tectrosigner::verify_mu(op.public_key, ByteView(mu), sig)) {
            log_line("the signature of the device did not verify, it was not returned");
            return CKR_DEVICE_ERROR;
        }
        if (sig.size() != kSignatureBytes) {
            return CKR_DEVICE_ERROR;
        }
        std::memcpy(signature, sig.data(), sig.size());
        *signature_len = sig.size();
        return CKR_OK;
    });
}

/* ---- verifying (on the host, the device is not used) ---- */

/* The start of a verification, with the signature of C_VerifySignatureInit or without one (C_VerifyInit). */
CK_RV Module::start_verification(CK_SESSION_HANDLE h, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key,
                                 bool with_signature, CK_BYTE_PTR signature, CK_ULONG signature_len) {
    std::shared_ptr<Session> s;
    const CK_RV state = use_session(h, s);
    if (state != CKR_OK) {
        return state;
    }
    if (with_signature && !mechanism) {
        /* C_VerifySignatureInit with no mechanism ends an operation that is active */
        std::lock_guard<std::mutex> lock(s->op_mu);
        s->verify.reset();
        return CKR_OK;
    }
    {
        std::lock_guard<std::mutex> lock(s->op_mu);
        if (s->verify) {
            return CKR_OPERATION_ACTIVE;
        }
    }
    if (with_signature && !signature && signature_len > 0) {
        return CKR_ARGUMENTS_BAD;
    }
    Bytes context;
    CK_RV rv = read_mechanism(mechanism, false, context);
    if (rv != CKR_OK) {
        return rv;
    }
    KeyObject k;
    bool is_private = false;
    if (!lookup_object(*s, key, k, is_private)) {
        return CKR_KEY_HANDLE_INVALID;
    }
    if (is_private) {
        return CKR_KEY_TYPE_INCONSISTENT; /* verifying takes the public key */
    }

    VerifyOperation op;
    op.public_key = k.public_key;
    op.context = std::move(context);
    if (with_signature) {
        op.with_signature = true;
        if (signature_len > 0) {
            op.signature.assign(signature, signature + signature_len);
        }
    }
    std::lock_guard<std::mutex> lock(s->op_mu);
    if (s->verify) {
        return CKR_OPERATION_ACTIVE;
    }
    s->verify = std::move(op);
    return CKR_OK;
}

CK_RV Module::verify_init(CK_SESSION_HANDLE h, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key) {
    return start_verification(h, mechanism, key, false, nullptr, 0);
}

CK_RV Module::verify_signature_init(CK_SESSION_HANDLE h, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key,
                                    CK_BYTE_PTR signature, CK_ULONG signature_len) {
    return start_verification(h, mechanism, key, true, signature, signature_len);
}

CK_RV Module::verify(CK_SESSION_HANDLE h, CK_BYTE_PTR data, CK_ULONG data_len, CK_BYTE_PTR signature,
                     CK_ULONG signature_len) {
    std::shared_ptr<Session> s;
    VerifyOperation op;
    CK_RV rv = CKR_OK;
    /* a verification ends with its answer, a good one or a bad one */
    const bool taken = begin_call(h, s, &Session::verify, op, rv, [&](VerifyOperation &current, CK_RV &why) {
        if (current.with_signature) {
            why = CKR_OPERATION_NOT_INITIALIZED; /* started with C_VerifySignatureInit, it ends with C_VerifySignature */
            return Take::Keep;
        }
        if (!current.hasher) {
            return Take::Yes;
        }
        why = CKR_OPERATION_ACTIVE; /* a multi part operation is under way, it ends with C_VerifyFinal */
        return Take::Keep;
    });
    if (!taken) {
        return rv;
    }
    if ((!data && data_len > 0) || (!signature && signature_len > 0)) {
        return CKR_ARGUMENTS_BAD;
    }
    if (signature_len != kSignatureBytes) {
        return CKR_SIGNATURE_LEN_RANGE;
    }
    const bool good = tectrosigner::verify(op.public_key, ByteView(data, static_cast<size_t>(data_len)),
                                           ByteView(signature, static_cast<size_t>(signature_len)), op.context);
    return good ? CKR_OK : CKR_SIGNATURE_INVALID;
}

CK_RV Module::verify_signature(CK_SESSION_HANDLE h, CK_BYTE_PTR data, CK_ULONG data_len) {
    std::shared_ptr<Session> s;
    VerifyOperation op;
    CK_RV rv = CKR_OK;
    const bool taken = begin_call(h, s, &Session::verify, op, rv, [&](VerifyOperation &current, CK_RV &why) {
        if (!current.with_signature) {
            why = CKR_OPERATION_NOT_INITIALIZED; /* started with C_VerifyInit */
            return Take::Keep;
        }
        if (!current.hasher) {
            return Take::Yes;
        }
        why = CKR_OPERATION_ACTIVE; /* the parts were started, it ends with C_VerifySignatureFinal */
        return Take::Keep;
    });
    if (!taken) {
        return rv;
    }
    if (!data && data_len > 0) {
        return CKR_ARGUMENTS_BAD;
    }
    if (op.signature.size() != kSignatureBytes) {
        return CKR_SIGNATURE_LEN_RANGE;
    }
    const bool good = tectrosigner::verify(op.public_key, ByteView(data, static_cast<size_t>(data_len)),
                                           ByteView(op.signature), op.context);
    return good ? CKR_OK : CKR_SIGNATURE_INVALID;
}

/* A part of a multi part verification, of C_VerifyUpdate (with_signature false) or C_VerifySignatureUpdate. */
CK_RV Module::verify_part(CK_SESSION_HANDLE h, CK_BYTE_PTR part, CK_ULONG part_len, bool with_signature) {
    std::shared_ptr<Session> s;
    const CK_RV state = use_session(h, s);
    if (state != CKR_OK) {
        return state;
    }
    std::lock_guard<std::mutex> lock(s->op_mu);
    if (!s->verify || s->verify->with_signature != with_signature) {
        return CKR_OPERATION_NOT_INITIALIZED;
    }
    VerifyOperation &op = *s->verify;
    if (!part && part_len > 0) {
        s->verify.reset();
        return CKR_ARGUMENTS_BAD;
    }
    try {
        if (!op.hasher) {
            op.hasher.reset(new MuHasher(op.public_key, op.context));
        }
        op.hasher->update(ByteView(part, static_cast<size_t>(part_len)));
    } catch (...) {
        s->verify.reset();
        throw;
    }
    return CKR_OK;
}

CK_RV Module::verify_update(CK_SESSION_HANDLE h, CK_BYTE_PTR part, CK_ULONG part_len) {
    return verify_part(h, part, part_len, false);
}

CK_RV Module::verify_signature_update(CK_SESSION_HANDLE h, CK_BYTE_PTR part, CK_ULONG part_len) {
    return verify_part(h, part, part_len, true);
}

CK_RV Module::verify_final(CK_SESSION_HANDLE h, CK_BYTE_PTR signature, CK_ULONG signature_len) {
    std::shared_ptr<Session> s;
    VerifyOperation op;
    CK_RV rv = CKR_OK;
    const bool taken = begin_call(h, s, &Session::verify, op, rv, [](VerifyOperation &current, CK_RV &why) {
        if (!current.with_signature) {
            return Take::Yes;
        }
        why = CKR_OPERATION_NOT_INITIALIZED; /* started with C_VerifySignatureInit, it ends with C_VerifySignatureFinal */
        return Take::Keep;
    });
    if (!taken) {
        return rv;
    }
    if (!signature && signature_len > 0) {
        return CKR_ARGUMENTS_BAD;
    }
    if (signature_len != kSignatureBytes) {
        return CKR_SIGNATURE_LEN_RANGE;
    }
    if (!op.hasher) {
        op.hasher.reset(new MuHasher(op.public_key, op.context)); /* no C_VerifyUpdate: the empty message */
    }
    const auto mu = op.hasher->finish();
    const bool good = tectrosigner::verify_mu(op.public_key, ByteView(mu),
                                              ByteView(signature, static_cast<size_t>(signature_len)));
    return good ? CKR_OK : CKR_SIGNATURE_INVALID;
}

CK_RV Module::verify_signature_final(CK_SESSION_HANDLE h) {
    std::shared_ptr<Session> s;
    VerifyOperation op;
    CK_RV rv = CKR_OK;
    const bool taken = begin_call(h, s, &Session::verify, op, rv, [](VerifyOperation &current, CK_RV &why) {
        if (current.with_signature) {
            return Take::Yes;
        }
        why = CKR_OPERATION_NOT_INITIALIZED; /* started with C_VerifyInit, it ends with C_VerifyFinal */
        return Take::Keep;
    });
    if (!taken) {
        return rv;
    }
    if (op.signature.size() != kSignatureBytes) {
        return CKR_SIGNATURE_LEN_RANGE;
    }
    if (!op.hasher) {
        op.hasher.reset(new MuHasher(op.public_key, op.context)); /* no part: the empty message */
    }
    const auto mu = op.hasher->finish();
    return tectrosigner::verify_mu(op.public_key, ByteView(mu), ByteView(op.signature)) ? CKR_OK
                                                                                        : CKR_SIGNATURE_INVALID;
}

}  // namespace pkcs11
}  // namespace tectrosigner
