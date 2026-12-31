/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "tectrosigner/device.h"

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <thread>

#include "core/session_internals.h"
#include "crypto/crypto.h"
#include "tectrosigner/product.h"
#include "tectrosigner/status.h"
#include "tectrosigner/verify.h"

namespace tectrosigner {
namespace {

/* The command numbers of the protocol. */
enum Command : uint16_t {
    CmdInfo = 1,
    CmdInit = 2,
    CmdLoginUser = 3,
    CmdLoginAdmin = 4,
    CmdLoginReset = 5,
    CmdLogout = 6,
    CmdKeygen = 7,
    CmdList = 8,
    CmdPubkey = 9,
    CmdSetLabel = 10,
    CmdUnlock = 11,
    CmdDelete = 12,
    CmdSignMu = 13,
    CmdChangePin = 14,
    CmdUnblock = 15,
    CmdFactory = 16,
    CmdHealth = 300,
    CmdNoise1 = 304,
    CmdNoise2 = 305,
    CmdEntropy = 306,
    CmdNoise = 308
};

/* The public enums are plain numbers, these tables map them to the commands. The asserts keep each table in the
 * order of its enum, so a new enumerator cannot be left out or end up in the wrong place. */
constexpr uint16_t kLoginCommands[] = {CmdLoginUser, CmdLoginAdmin, CmdLoginReset};
static_assert(static_cast<int>(Role::User) == 0 && static_cast<int>(Role::Admin) == 1 &&
                      static_cast<int>(Role::Reset) == 2 &&
                      static_cast<int>(Role::Reset) + 1 ==
                              static_cast<int>(sizeof(kLoginCommands) / sizeof(kLoginCommands[0])),
              "kLoginCommands follows the order of Role");
constexpr uint16_t kRandomCommands[] = {CmdEntropy, CmdNoise, CmdNoise1, CmdNoise2};
static_assert(static_cast<int>(RandomSource::Entropy) == 0 && static_cast<int>(RandomSource::Noise) == 1 &&
                      static_cast<int>(RandomSource::Noise1) == 2 && static_cast<int>(RandomSource::Noise2) == 3 &&
                      static_cast<int>(RandomSource::Noise2) + 1 ==
                              static_cast<int>(sizeof(kRandomCommands) / sizeof(kRandomCommands[0])),
              "kRandomCommands follows the order of RandomSource");

/* A value that is not an enumerator (a cast from an int) is refused before a byte is sent. */
uint16_t login_command(Role role) {
    const size_t i = static_cast<size_t>(role);
    if (i >= sizeof(kLoginCommands) / sizeof(kLoginCommands[0])) {
        throw std::invalid_argument("not a role");
    }
    return kLoginCommands[i];
}

uint16_t random_command(RandomSource source) {
    const size_t i = static_cast<size_t>(source);
    if (i >= sizeof(kRandomCommands) / sizeof(kRandomCommands[0])) {
        throw std::invalid_argument("not a random source");
    }
    return kRandomCommands[i];
}

constexpr size_t kEntryBytes = 43;

void need_slot(int slot) {
    if (slot < 0 || slot >= kSlotCount) {
        throw std::invalid_argument("a slot is 0 to 31");
    }
}

void need_secret(ByteView s, const char *what) {
    if (s.size() < kSecretMinBytes || s.size() > kSecretMaxBytes) {
        throw std::invalid_argument(std::string("the ") + what + " must be 8 to 64 bytes");
    }
}

Bytes label_bytes(const std::string &label) {
    if (label.size() > kLabelBytes) {
        throw std::invalid_argument("a label is at most 32 bytes");
    }
    Bytes b(kLabelBytes, 0);
    std::copy(label.begin(), label.end(), b.begin());
    return b;
}

bool retry_safe(uint16_t cmd) {
    switch (cmd) {
        case CmdInfo:
        case CmdList:
        case CmdPubkey:
        case CmdSignMu:
        case CmdHealth:
        case CmdNoise1:
        case CmdNoise2:
        case CmdEntropy:
        case CmdNoise:
        case CmdLoginUser:
        case CmdLoginAdmin:
        case CmdLoginReset: /* the library holds the secret of a login only for the call */
            return true;
        default:
            return false;
    }
}

/* The note for a command that is not repeated after a failure on the line: the device may have done the work. */
std::string uncertain_note(uint16_t cmd) {
    switch (cmd) {
        case CmdKeygen:
        case CmdDelete:
        case CmdSetLabel:
        case CmdUnlock:
            return ". The command was not repeated, and the device may have done the work. Check the slots with list";
        case CmdInit:
        case CmdFactory:
            return ". The command was not repeated, and the device may have done the work. Check the device state with info";
        case CmdChangePin:
        case CmdUnblock:
            return ". The command was not repeated, and the device may have changed the PIN. "
                   "Check with info and then a login (a wrong secret uses a try)";
        case CmdLogout:
            return ". The command was not repeated, and the device may have kept the login. "
                   "A new session, or closing the program, ends it";
        case CmdLoginUser:
        case CmdLoginAdmin:
        case CmdLoginReset:
            return ". The device counts a try before it checks the secret, so a wrong secret may have used more than one try";
        default:
            return "";
    }
}

/* The commands that need a role and are repeated. */
bool needs_role(uint16_t cmd) {
    return cmd == CmdList || cmd == CmdPubkey || cmd == CmdSignMu;
}

void sleep_ms(int ms) {
    if (ms > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    }
}

bool same(ByteView a, ByteView b) {
    return a.size() == b.size() && std::equal(a.data(), a.data() + a.size(), b.data());
}

LoginResult tries_result(const CommandReply &r) {
    LoginResult l;
    l.status = r.status;
    l.tries_left = r.data.empty() ? 0xFF : r.data[0];
    return l;
}

}  // namespace

std::string command_name(uint16_t cmd) {
    switch (cmd) {
        case 0:
            return "HELLO";
        case CmdInfo:
            return "INFO";
        case CmdInit:
            return "INIT";
        case CmdLoginUser:
            return "LOGIN_USER";
        case CmdLoginAdmin:
            return "LOGIN_ADMIN";
        case CmdLoginReset:
            return "LOGIN_RESET";
        case CmdLogout:
            return "LOGOUT";
        case CmdKeygen:
            return "KEYGEN";
        case CmdList:
            return "LIST";
        case CmdPubkey:
            return "PUBKEY";
        case CmdSetLabel:
            return "SET_LABEL";
        case CmdUnlock:
            return "UNLOCK_SLOT";
        case CmdDelete:
            return "DELETE_SLOT";
        case CmdSignMu:
            return "SIGN_MU";
        case CmdChangePin:
            return "CHANGE_PIN";
        case CmdUnblock:
            return "UNBLOCK_PIN";
        case CmdFactory:
            return "FACTORY_RESET";
        case CmdHealth:
            return "HEALTH_STATUS";
        case CmdNoise1:
            return "GET_NOISE1";
        case CmdNoise2:
            return "GET_NOISE2";
        case CmdEntropy:
            return "GET_ENTROPY";
        case CmdNoise:
            return "GET_NOISE";
        default:
            return "command " + std::to_string(cmd);
    }
}

namespace {

/* A failure of the line, as opposed to a status of the device. */
bool line_error(ErrorKind k) {
    return k == ErrorKind::NoAnswer || k == ErrorKind::Truncated || k == ErrorKind::BadFrame;
}

/* Opens a session, and sends the HELLO again (with a fresh encapsulation) when the line fails. A status of the device
 * is thrown at once. */
std::unique_ptr<Session> open_session(Transport &t, const PublicKeyFile &key, const SessionOptions &options,
                                      const RetryPolicy &policy, RetryStats &stats,
                                      const std::function<void(const RetryEvent &)> &observer) {
    const int max_tries = std::max(1, policy.max_tries);
    for (int attempt = 1;; attempt++) {
        ErrorKind kind = ErrorKind::NoAnswer;
        std::string what;
        try {
            /* bytes left from an earlier connection would be taken for the answer */
            sleep_ms(policy.settle_ms);
            t.discard_input(policy.quiet_ms);
            sleep_ms(policy.settle_ms);
            return Session::open(t, key, options);
        } catch (const PortBusyError &) {
            throw;
        } catch (const IoError &e) {
            if (attempt >= max_tries) {
                throw IoError(max_tries > 1 ? std::string(e.what()) + " (after " + std::to_string(max_tries) + " tries)"
                                            : e.what());
            }
            what = e.what();
        } catch (const Error &e) {
            if (!line_error(e.kind())) {
                throw;
            }
            if (attempt >= max_tries) {
                throw Error(e.kind(),
                            max_tries > 1 ? std::string(e.what()) + " (after " + std::to_string(max_tries) + " tries)"
                                          : e.what(),
                            e.status());
            }
            kind = e.kind();
            what = e.what();
        }
        stats.retries++;
        if (observer) {
            observer(RetryEvent{0, attempt, max_tries, kind, what});
        }
    }
}

}  // namespace

Device::Device(std::unique_ptr<Session> s, Transport &t, const PublicKeyFile &key, SessionOptions o, RetryPolicy p,
               RetryStats st, std::function<void(const RetryEvent &)> obs)
    : session_(std::move(s)),
      transport_(&t),
      key_(key),
      options_(o),
      policy_(p),
      stats_(st),
      observer_(std::move(obs)) {}

Device::~Device() = default;

std::unique_ptr<Device> Device::open(Transport &transport, const PublicKeyFile &key, SessionOptions options,
                                     RetryPolicy policy, std::function<void(const RetryEvent &)> observer) {
    RetryStats stats;
    std::unique_ptr<Session> s = open_session(transport, key, options, policy, stats, observer);
    stats.sessions++;
    return std::unique_ptr<Device>(
            new Device(std::move(s), transport, key, options, policy, stats, std::move(observer)));
}

void Device::set_retry_policy(const RetryPolicy &policy) {
    std::lock_guard<std::mutex> lock(mutex_);
    policy_ = policy;
}

void Device::reset_retry_stats() {
    std::lock_guard<std::mutex> lock(mutex_);
    stats_ = RetryStats();
}

void Device::set_relogin_callback(ReloginCallback callback) {
    std::lock_guard<std::mutex> lock(mutex_);
    relogin_ = std::move(callback);
}

void Device::set_retry_observer(std::function<void(const RetryEvent &)> observer) {
    std::lock_guard<std::mutex> lock(mutex_);
    observer_ = std::move(observer);
}

RetryStats Device::retry_stats() {
    std::lock_guard<std::mutex> lock(mutex_);
    return stats_;
}

/* Opens a new session. The logins of the caller are gone with the old one, and the library does not log in again. */
void Device::reopen() {
    std::unique_ptr<Session> fresh = open_session(*transport_, key_, options_, policy_, stats_, observer_);
    session_ = std::move(fresh);
    stats_.sessions++;
    login_lost_ = true;
}

/* Wipes a Secret on every way out of a scope, exceptions included. */
struct WipeGuard {
    Secret &s;

    ~WipeGuard() { s.wipe(); }
};

/* After a new session, logs in with the secret that the relogin callback gives, so that a command that needs a role can
 * be repeated. A refusal by the device ends the command. */
void Device::relogin_if_possible(uint16_t cmd) {
    if (!relogin_ || !needs_role(cmd) || !(had_user_ || had_admin_)) {
        return;
    }
    const Role role = had_user_ ? Role::User : Role::Admin;
    Secret secret;
    WipeGuard guard{secret};
    bool got = false;
    try {
        got = relogin_(role, secret);
    } catch (...) {
        got = false;
    }
    if (!got || secret.size() < kSecretMinBytes || secret.size() > kSecretMaxBytes) {
        return; /* the repeat will get the status 36 */
    }
    CommandReply r = run(login_command(role), secret, kAuthTimeoutMs);
    secret.wipe();
    if (r.status == 0) {
        logged_in(role);
        return;
    }
    (role == Role::User ? had_user_ : had_admin_) = false;
    throw Error(ErrorKind::DeviceStatus,
                std::string("the login in the new session was refused: ") + status_text(r.status) +
                        (r.status == 31 ? ". The device counted a try" : ""),
                r.status);
}

/* Every command goes through here, with the lock held. */
CommandReply Device::run(uint16_t cmd, ByteView data, int timeout_ms, Secret *wipe_after_send) {
    const int max_tries = retry_safe(cmd) ? std::max(1, policy_.max_tries) : 1;
    for (int attempt = 1;; attempt++) {
        bool sent = false, opening = false;
        try {
            if (attempt > 1 || suspect_) {
                opening = true;
                reopen(); /* a HELLO that fails on all its tries ends the command, it is not another try of it */
                suspect_ = false;
                relogin_if_possible(cmd); /* the same for the login */
                opening = false;
            }
            sent = true;
            SessionInternals::send_command(*session_, cmd, data);
            if (wipe_after_send) {
                wipe_after_send->wipe(); /* only commands that are never repeated pass a secret */
            }
            return SessionInternals::receive_reply(*session_, timeout_ms);
        } catch (const PortBusyError &) {
            throw;
        } catch (const InterruptedError &) {
            suspect_ = true; /* a reply may be half read, the next command opens a new session */
            throw;
        } catch (const IoError &e) {
            suspect_ = true;
            if (opening) {
                throw;
            }
            if (attempt >= max_tries) {
                std::string msg = e.what();
                if (max_tries > 1) {
                    msg += " (after " + std::to_string(max_tries) + " tries)";
                }
                if (sent) {
                    msg += uncertain_note(cmd);
                }
                throw IoError(msg);
            }
            stats_.retries++;
            if (observer_) {
                observer_(RetryEvent{cmd, attempt, max_tries, ErrorKind::NoAnswer, e.what()});
            }
        } catch (const Error &e) {
            const bool line = e.kind() == ErrorKind::NoAnswer || e.kind() == ErrorKind::Truncated ||
                              e.kind() == ErrorKind::BadFrame;
            if (!line) {
                throw; /* a status of the device, or a key file problem, is never retried */
            }
            suspect_ = true;
            if (opening) {
                throw;
            }
            if (attempt >= max_tries) {
                std::string msg = e.what();
                if (max_tries > 1) {
                    msg += " (after " + std::to_string(max_tries) + " tries)";
                }
                if (sent) {
                    msg += uncertain_note(cmd);
                }
                throw Error(e.kind(), msg, e.status());
            }
            stats_.retries++;
            if (observer_) {
                observer_(RetryEvent{cmd, attempt, max_tries, e.kind(), e.what()});
            }
        } catch (...) {
            suspect_ = true; /* whatever it was, a frame may have gone out without a valid reply */
            throw;
        }
    }
}

void Device::logged_in(Role role) {
    if (role == Role::Reset) {
        return; /* the reset role does not replace the user role */
    }
    login_lost_ = false;
    if (role == Role::User) {
        had_user_ = true;
    } else if (role == Role::Admin) {
        had_admin_ = true;
    }
}

CommandReply Device::checked(uint16_t cmd, ByteView data, int timeout_ms, Secret *wipe_after_send) {
    CommandReply r = run(cmd, data, timeout_ms, wipe_after_send);
    if (r.status != 0) {
        std::string msg = status_text(r.status);
        if (r.status == 36 && login_lost_) {
            msg += ". A new session was opened after a communication error, so the login is gone. "
                   "Log in again and repeat the command";
        }
        throw Error(ErrorKind::DeviceStatus, msg, r.status);
    }
    return r;
}

DeviceInfo Device::info() {
    std::lock_guard<std::mutex> lock(mutex_);
    CommandReply r = checked(CmdInfo);
    if (r.data.size() != 22) {
        throw Error(ErrorKind::BadFrame, "info: the reply has an unexpected size");
    }
    DeviceInfo i;
    i.serial.assign(r.data.begin(), r.data.begin() + 16);
    i.firmware_major = r.data[16];
    i.firmware_minor = r.data[17];
    const char *product = product_name(i.firmware_major);
    if (!product) {
        throw Error(ErrorKind::UnknownModel, "this TectroSigner model (firmware " + std::to_string(i.firmware_major) +
                                                     "." + std::to_string(i.firmware_minor) +
                                                     ") needs a newer version of tsigner");
    }
    i.product = product;
    i.protocol_version = r.data[18];
    i.state = static_cast<DeviceState>(r.data[19]);
    i.protection = static_cast<Protection>(r.data[20]);
    i.flags = r.data[21];
    return i;
}

uint8_t Device::health_status() {
    std::lock_guard<std::mutex> lock(mutex_);
    CommandReply r = run(CmdHealth, ByteView(), 0);
    if (!r.data.empty()) {
        throw Error(ErrorKind::BadFrame, "health: the reply has an unexpected size");
    }
    return r.status;
}

Bytes Device::random_block(RandomSource source) {
    std::lock_guard<std::mutex> lock(mutex_);
    CommandReply r = checked(random_command(source));
    if (r.data.size() != kRandomBlockBytes) {
        throw Error(ErrorKind::BadFrame, "random data: the reply has an unexpected size");
    }
    return std::move(r.data);
}

void Device::random_stream(RandomSource source, const std::function<bool(const Bytes &)> &sink) {
    for (;;) {
        Bytes block = random_block(source); /* the lock is per block, so other threads can work in between */
        if (!sink(block)) {
            return;
        }
    }
}

LoginResult Device::login(Role role, ByteView secret) {
    need_secret(secret, "secret");
    std::lock_guard<std::mutex> lock(mutex_);
    CommandReply r = run(login_command(role), secret, kAuthTimeoutMs);
    if (r.status == 0) {
        logged_in(role);
    }
    return tries_result(r);
}

LoginResult Device::login(Role role, Secret &secret) {
    WipeGuard guard{secret};
    need_secret(secret, "secret");
    std::lock_guard<std::mutex> lock(mutex_);
    CommandReply r = run(login_command(role), secret, kAuthTimeoutMs);
    secret.wipe();
    if (r.status == 0) {
        logged_in(role);
    }
    return tries_result(r);
}

void Device::logout() {
    std::lock_guard<std::mutex> lock(mutex_);
    checked(CmdLogout);
    login_lost_ = false;
    had_user_ = had_admin_ = false;
}

void Device::initialize(ByteView user, ByteView admin, ByteView reset) {
    need_secret(user, "user PIN");
    need_secret(admin, "admin PIN");
    need_secret(reset, "reset code");
    if (same(user, admin) || same(user, reset) || same(admin, reset)) {
        throw std::invalid_argument("the user PIN, the admin PIN and the reset code must differ");
    }
    Secret data(3 + user.size() + admin.size() + reset.size());
    data.data()[0] = static_cast<uint8_t>(user.size());
    data.data()[1] = static_cast<uint8_t>(admin.size());
    data.data()[2] = static_cast<uint8_t>(reset.size());
    uint8_t *p = data.data() + 3;
    for (ByteView v : {user, admin, reset}) {
        std::copy(v.data(), v.data() + v.size(), p);
        p += v.size();
    }
    std::lock_guard<std::mutex> lock(mutex_);
    checked(CmdInit, data, kAuthTimeoutMs, &data);
    had_user_ = had_admin_ = false;
}

LoginResult Device::change_pin(ByteView old_pin, ByteView new_pin) {
    need_secret(old_pin, "current user PIN");
    need_secret(new_pin, "new user PIN");
    if (same(old_pin, new_pin)) {
        throw std::invalid_argument("the new user PIN is the same as the old one");
    }
    Secret data(2 + old_pin.size() + new_pin.size());
    data.data()[0] = static_cast<uint8_t>(old_pin.size());
    data.data()[1] = static_cast<uint8_t>(new_pin.size());
    std::copy(old_pin.data(), old_pin.data() + old_pin.size(), data.data() + 2);
    std::copy(new_pin.data(), new_pin.data() + new_pin.size(), data.data() + 2 + old_pin.size());
    std::lock_guard<std::mutex> lock(mutex_);
    CommandReply r = run(CmdChangePin, data, kAuthTimeoutMs, &data);
    return tries_result(r);
}

void Device::unblock_user_pin(ByteView new_pin) {
    need_secret(new_pin, "new user PIN");
    Secret data(1 + new_pin.size());
    data.data()[0] = 0;
    std::copy(new_pin.data(), new_pin.data() + new_pin.size(), data.data() + 1);
    std::lock_guard<std::mutex> lock(mutex_);
    checked(CmdUnblock, data, kAuthTimeoutMs, &data);
}

void Device::unblock_admin_pin() {
    const uint8_t target = 1;
    std::lock_guard<std::mutex> lock(mutex_);
    checked(CmdUnblock, ByteView(&target, 1), kAuthTimeoutMs);
}

void Device::factory_reset() {
    std::lock_guard<std::mutex> lock(mutex_);
    checked(CmdFactory, ByteView::text("WIPE"), kAuthTimeoutMs);
    had_user_ = had_admin_ = false;
}

Bytes Device::generate_key(int slot, const std::string &label, uint64_t created_unix_seconds) {
    need_slot(slot);
    Bytes data = {static_cast<uint8_t>(slot)};
    Bytes l = label_bytes(label);
    data.insert(data.end(), l.begin(), l.end());
    for (int i = 0; i < 8; i++) {
        data.push_back(static_cast<uint8_t>(created_unix_seconds >> (8 * i)));
    }
    std::lock_guard<std::mutex> lock(mutex_);
    CommandReply r = checked(CmdKeygen, data, kAuthTimeoutMs);
    if (r.data.size() != crypto::kMlDsa87PublicKeyBytes) {
        throw Error(ErrorKind::BadFrame, "keygen: the reply has an unexpected size");
    }
    return std::move(r.data);
}

std::vector<SlotInfo> Device::list_slots() {
    std::lock_guard<std::mutex> lock(mutex_);
    CommandReply r = checked(CmdList, ByteView(), kAuthTimeoutMs);
    if (r.data.size() != kSlotCount * kEntryBytes) {
        throw Error(ErrorKind::BadFrame, "list: the reply has an unexpected size");
    }
    std::vector<SlotInfo> out;
    for (int i = 0; i < kSlotCount; i++) {
        const uint8_t *e = r.data.data() + i * kEntryBytes;
        SlotInfo s;
        s.slot = i;
        s.state = static_cast<SlotState>(e[0]);
        s.locked = (e[1] & 1) != 0;
        s.algorithm = static_cast<SlotAlgorithm>(e[2]);
        size_t n = 0;
        while (n < kLabelBytes && e[3 + n] != 0) {
            n++;
        }
        s.label.assign(reinterpret_cast<const char *>(e + 3), n);
        for (int k = 0; k < 8; k++) {
            s.created_unix_seconds |= static_cast<uint64_t>(e[3 + kLabelBytes + k]) << (8 * k);
        }
        out.push_back(s);
    }
    return out;
}

Bytes Device::public_key_locked(int slot) {
    need_slot(slot);
    const uint8_t d = static_cast<uint8_t>(slot);
    CommandReply r = checked(CmdPubkey, ByteView(&d, 1), kAuthTimeoutMs);
    if (r.data.size() != crypto::kMlDsa87PublicKeyBytes) {
        throw Error(ErrorKind::BadFrame, "pubkey: the reply has an unexpected size");
    }
    return std::move(r.data);
}

Bytes Device::public_key(int slot) {
    std::lock_guard<std::mutex> lock(mutex_);
    return public_key_locked(slot);
}

void Device::set_slot_label(int slot, const std::string &label) {
    need_slot(slot);
    Bytes data = {static_cast<uint8_t>(slot)};
    Bytes l = label_bytes(label);
    data.insert(data.end(), l.begin(), l.end());
    std::lock_guard<std::mutex> lock(mutex_);
    checked(CmdSetLabel, data, kAuthTimeoutMs);
}

int Device::unlock_slot(int slot) {
    need_slot(slot);
    const uint8_t d = static_cast<uint8_t>(slot);
    std::lock_guard<std::mutex> lock(mutex_);
    CommandReply r = checked(CmdUnlock, ByteView(&d, 1), kAuthTimeoutMs);
    if (r.data.size() != 1) {
        throw Error(ErrorKind::BadFrame, "unlock: the reply has an unexpected size");
    }
    return r.data[0];
}

void Device::delete_slot(int slot) {
    need_slot(slot);
    const uint8_t d = static_cast<uint8_t>(slot);
    std::lock_guard<std::mutex> lock(mutex_);
    checked(CmdDelete, ByteView(&d, 1), kAuthTimeoutMs);
}

Bytes Device::sign_mu(int slot, ByteView mu) {
    need_slot(slot);
    if (mu.size() != kMuBytes) {
        throw std::invalid_argument("mu is 64 bytes");
    }
    Bytes data = {static_cast<uint8_t>(slot)};
    data.insert(data.end(), mu.data(), mu.data() + mu.size());
    std::lock_guard<std::mutex> lock(mutex_);
    CommandReply r = checked(CmdSignMu, data, kSignTimeoutMs);
    if (r.data.size() != crypto::kMlDsa87SignatureBytes) {
        throw Error(ErrorKind::BadFrame, "sign: the reply has an unexpected size");
    }
    return std::move(r.data);
}

SignResult Device::sign(int slot, ByteView message, ByteView context) {
    need_slot(slot);
    if (context.size() > crypto::kMlDsaMaxContextBytes) {
        throw std::invalid_argument("the context string of ML-DSA is at most 255 bytes");
    }
    SignResult out;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        out.public_key = public_key_locked(slot);
    }
    const auto mu = compute_mu(out.public_key, message, context);
    out.signature = sign_mu(slot, mu);
    if (!verify(out.public_key, message, out.signature, context)) {
        throw BadSignatureError(
                "the signature of the device does NOT verify against the signing public key of the slot");
    }
    return out;
}

}  // namespace tectrosigner
