/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

/* The state of the PKCS#11 module: the tokens (one for each device), their sessions and the login state. */

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "config.h"
#include "log.h"
#include "pkcs11/pkcs11.h"
#include "provider.h"
#include "tectrosigner/device.h"
#include "tectrosigner/status.h"
#include "tectrosigner/verify.h"

namespace tectrosigner {
namespace pkcs11 {

/* The key of one slot of the device. The private key object and the public key object of a slot are made from it. */
struct KeyObject {
    int slot = 0;
    std::string label;
    uint64_t created = 0;
    Bytes public_key;      /* 2592 bytes */
    std::string unique_id; /* lower case hex of the SHA-256 of the public key */
    Bytes public_key_info; /* DER SubjectPublicKeyInfo */
};

/* One token, one device. The first group of fields belongs to the module lock (Module::mu_), the second to dev_mu. */
struct Token {
    Token(CK_SLOT_ID i, PublicKeyFile k) : id(i), serial(k.serial()), key(std::move(k)) {}

    const CK_SLOT_ID id;
    const std::string serial;
    const PublicKeyFile key;

    /* module lock */
    std::string port;
    bool event_pending = false;

    /* set by the scan, read by everyone */
    std::atomic<bool> present{false};

    /* device lock: the connection. Every command to the device is made while it is held. */
    std::mutex dev_mu;
    std::unique_ptr<Transport> transport;
    std::unique_ptr<Device> device;

    /* changed with dev_mu held, may be read without it */
    std::atomic<int> sessions{0};
    std::atomic<bool> logged_in{false};
    std::atomic<uint64_t> generation{1}; /* grows every time the connection is lost, sessions of older ones are dead */
    std::atomic<CK_RV> lost_rv{CKR_DEVICE_REMOVED};
    std::atomic<int> tries_left{-1}; /* from the last login answer, -1 if unknown */
    std::atomic<bool> pin_locked{false};
    std::atomic<bool> error_state{false};

    /* The key objects. They are read from the device after the login (LIST and PUBKEY need a role) and dropped with the
   * login, so nothing is visible while the token is logged out. Guarded by obj_mu, never by dev_mu, so that attributes
   * can be read while a signature is made. login_epoch grows with every login and every end of a login. */
    std::mutex obj_mu;
    std::map<int, KeyObject> objects;
    std::atomic<uint64_t> login_epoch{1};

    /* the last INFO of the device, so that C_GetTokenInfo does not need the port while a command runs */
    std::mutex info_mu;
    DeviceInfo info;
    bool info_valid = false;
    std::chrono::steady_clock::time_point info_time;
};

/* The operations of a session. A session has one search, one signing and one verifying operation at most. */
struct SignOperation {
    int slot = 0;
    Bytes public_key; /* the key as the application saw it, the device must still report this one when it signs */
    Bytes context;
    uint64_t epoch = 0;
    /* made at the first C_SignUpdate. While it exists the operation is a multi part one. */
    std::unique_ptr<MuHasher> hasher;
};

struct VerifyOperation {
    Bytes public_key;
    Bytes context;
    /* started with C_VerifySignatureInit: the signature came with the start, and the parts end with C_VerifySignatureFinal */
    bool with_signature = false;
    Bytes signature;
    std::unique_ptr<MuHasher> hasher;
};

struct FindOperation {
    std::vector<CK_OBJECT_HANDLE> found;
    size_t next = 0;
};

struct Session {
    CK_SESSION_HANDLE handle = 0;
    std::shared_ptr<Token> token;
    uint64_t generation = 0;

    std::mutex op_mu; /* guards the three operations */
    std::optional<FindOperation> find;
    std::optional<SignOperation> sign;
    std::optional<VerifyOperation> verify;
};

class Module {
public:
    Module(std::unique_ptr<DeviceProvider> provider, Config config);
    ~Module();

    /* C_Finalize: logs out, closes the ports and wakes C_WaitForSlotEvent. */
    void shutdown();

    /* After a fork: the child must not talk to the device over the port of the parent. */
    void abandon() { abandoned_ = true; }

    CK_RV get_slot_list(CK_BBOOL token_present, CK_SLOT_ID_PTR list, CK_ULONG_PTR count);
    CK_RV get_slot_info(CK_SLOT_ID slot, CK_SLOT_INFO_PTR info);
    CK_RV get_token_info(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR info);
    CK_RV get_mechanism_list(CK_SLOT_ID slot, CK_MECHANISM_TYPE_PTR list, CK_ULONG_PTR count);
    CK_RV get_mechanism_info(CK_SLOT_ID slot, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info);
    CK_RV wait_for_slot_event(CK_FLAGS flags, CK_SLOT_ID_PTR slot);

    CK_RV open_session(CK_SLOT_ID slot, CK_FLAGS flags, CK_SESSION_HANDLE_PTR out);
    CK_RV close_session(CK_SESSION_HANDLE h);
    CK_RV close_all_sessions(CK_SLOT_ID slot);
    CK_RV get_session_info(CK_SESSION_HANDLE h, CK_SESSION_INFO_PTR info);
    CK_RV session_cancel(CK_SESSION_HANDLE h, CK_FLAGS flags);
    CK_RV login(CK_SESSION_HANDLE h, CK_USER_TYPE type, const uint8_t *pin, CK_ULONG pin_len);
    CK_RV logout(CK_SESSION_HANDLE h);
    CK_RV generate_random(CK_SESSION_HANDLE h, CK_BYTE_PTR out, CK_ULONG len);

    /* objects, signing and verifying (objects.cpp) */
    CK_RV find_objects_init(CK_SESSION_HANDLE h, CK_ATTRIBUTE_PTR templ_ptr, CK_ULONG count);
    CK_RV find_objects(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE_PTR out, CK_ULONG max, CK_ULONG_PTR found);
    CK_RV find_objects_final(CK_SESSION_HANDLE h);
    CK_RV get_attribute_value(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE object, CK_ATTRIBUTE_PTR values, CK_ULONG count);
    CK_RV get_object_size(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE object, CK_ULONG_PTR size);
    CK_RV sign_init(CK_SESSION_HANDLE h, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key);
    CK_RV sign_update(CK_SESSION_HANDLE h, CK_BYTE_PTR part, CK_ULONG part_len);
    CK_RV sign_final(CK_SESSION_HANDLE h, CK_BYTE_PTR signature, CK_ULONG_PTR signature_len);
    CK_RV sign(CK_SESSION_HANDLE h, CK_BYTE_PTR data, CK_ULONG data_len, CK_BYTE_PTR signature,
               CK_ULONG_PTR signature_len);
    CK_RV verify_init(CK_SESSION_HANDLE h, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key);
    CK_RV verify_update(CK_SESSION_HANDLE h, CK_BYTE_PTR part, CK_ULONG part_len);
    CK_RV verify_final(CK_SESSION_HANDLE h, CK_BYTE_PTR signature, CK_ULONG signature_len);
    CK_RV verify(CK_SESSION_HANDLE h, CK_BYTE_PTR data, CK_ULONG data_len, CK_BYTE_PTR signature,
                 CK_ULONG signature_len);
    /* the verification of PKCS#11 3.2, where the signature is given at the start */
    CK_RV verify_signature_init(CK_SESSION_HANDLE h, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key,
                                CK_BYTE_PTR signature, CK_ULONG signature_len);
    CK_RV verify_signature(CK_SESSION_HANDLE h, CK_BYTE_PTR data, CK_ULONG data_len);
    CK_RV verify_signature_update(CK_SESSION_HANDLE h, CK_BYTE_PTR part, CK_ULONG part_len);
    CK_RV verify_signature_final(CK_SESSION_HANDLE h);

    /* Finds the session. A session of a lost connection is found too, and use_device reports its loss. */
    std::shared_ptr<Session> find_session(CK_SESSION_HANDLE h);

    /* Runs f(device, token) with the device lock held, on the connection that the session belongs to.
   * f returns a CK_RV. Failures of the device are turned into a CK_RV here, so f may throw them:
   *   IoError                 -> CKR_DEVICE_REMOVED (the connection is dropped, the sessions are dead)
   *   Error (no answer, ...)  -> CKR_DEVICE_ERROR (the connection is dropped)
   *   Error (device status)   -> the CK_RV of that status
   *   std::invalid_argument   -> CKR_ARGUMENTS_BAD */
    CK_RV use_device(const std::shared_ptr<Session> &s, const std::function<CK_RV(Device &, Token &)> &f);

private:
    /* What a call does with the operation of a session after it looked at it. */
    enum class Take { Yes, Keep, Drop };

    std::shared_ptr<Token> find_token(CK_SLOT_ID id);

    /* The devices: the steps of scan(). */
    void scan(bool events);
    bool read_devices(std::vector<UsbDevice> &devices);
    std::vector<PublicKeyFile> reload_keys_if_missing(const std::vector<UsbDevice> &devices);
    void add_tokens_locked(const std::vector<UsbDevice> &devices);
    bool update_presence_locked(const std::vector<UsbDevice> &devices, bool events);
    void scan_if_stale();

    /* The token info: the saved answer, or a new one from the device. */
    bool read_info(Token &t, DeviceInfo &out);
    bool query_info(Token &t, const std::string &port, DeviceInfo &out);
    CK_RV connect_locked(Token &t, const std::string &port);
    void drop_connection_locked(Token &t, CK_RV why);
    void close_connection_locked(Token &t);
    void release_session(const Session &s);
    CK_RV map_status(int status, Token &t);
    /* the reason a session cannot be used (its device is gone), CKR_OK if it can */
    CK_RV session_state(const Session &s);
    /* the object of a handle on the token of the session, if the token is logged in and has it */
    bool lookup_object(const Session &s, CK_OBJECT_HANDLE handle, KeyObject &out, bool &is_private);
    /* Finds the session of a handle and checks that its device is still there. */
    CK_RV use_session(CK_SESSION_HANDLE h, std::shared_ptr<Session> &s);
    /* The start of sign, sign_final, verify and verify_final: use_session, then takes the operation (objects.cpp). */
    template <typename Op, typename Check>
    bool begin_call(CK_SESSION_HANDLE h, std::shared_ptr<Session> &s, std::optional<Op> Session::*member, Op &op,
                    CK_RV &rv, Check check);
    /* The start of a verification, and a part of a multi part one (objects.cpp). */
    CK_RV start_verification(CK_SESSION_HANDLE h, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key, bool with_signature,
                             CK_BYTE_PTR signature, CK_ULONG signature_len);
    CK_RV verify_part(CK_SESSION_HANDLE h, CK_BYTE_PTR part, CK_ULONG part_len, bool with_signature);
    /* Reads the keys of the device again (objects.cpp). */
    CK_RV refresh_objects(const std::shared_ptr<Session> &s);

    std::unique_ptr<DeviceProvider> provider_;
    Config config_;

    std::mutex mu_;
    std::condition_variable cv_;
    bool finalized_ = false;
    int waiters_ = 0;
    std::vector<std::shared_ptr<Token>> tokens_;
    std::map<std::string, PublicKeyFile> keys_;
    std::set<std::string> unkeyed_logged_; /* the devices that the log named as having no key file */
    std::mutex unknown_mu_;
    std::set<std::string> unknown_model_logged_; /* the devices of a newer model that the log named */
    std::map<CK_SESSION_HANDLE, std::shared_ptr<Session>> sessions_;
    CK_SESSION_HANDLE next_session_ = 1;
    std::chrono::steady_clock::time_point last_key_load_;
    std::atomic<int64_t> last_scan_ms_{0};
    std::atomic<bool> abandoned_{false};
};

}  // namespace pkcs11
}  // namespace tectrosigner
