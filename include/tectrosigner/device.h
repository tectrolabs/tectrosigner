/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "tectrosigner/bytes.h"
#include "tectrosigner/public_key_file.h"
#include "tectrosigner/secret.h"
#include "tectrosigner/status.h"
#include "tectrosigner/transport.h"

namespace tectrosigner {

class Session;

/** The time limits of a session. */
struct SessionOptions {
    int hello_timeout_ms =
            10000; /* the wait for the answer to the HELLO, long because a device may be busy at start-up */
    int reply_timeout_ms = 5000; /* the wait for the first byte of a reply (a command can pass its own) */
    int frame_gap_ms = 2000;     /* the longest gap inside a frame. A gap that is too short costs a new session */
};

/** The reply to a command: the status byte of the device and then the data. */
struct CommandReply {
    uint8_t status = 0;
    Bytes data;
};

/** The size of one block of random data, in bytes. */
constexpr size_t kRandomBlockBytes = 16000;
/** The number of key slots of a device. A slot is numbered 0 to 31. */
constexpr int kSlotCount = 32;
/** The longest label of a key, in bytes of UTF-8. */
constexpr size_t kLabelBytes = 32;
/** The shortest secret (a PIN or a reset code), in bytes. */
constexpr size_t kSecretMinBytes = 8;
/** The longest secret (a PIN or a reset code), in bytes. */
constexpr size_t kSecretMaxBytes = 64;
/** The wait for the reply to initialize() or to a login, in milliseconds (initialize() takes about 2 s and a login about 1 s). */
constexpr int kAuthTimeoutMs = 15000;
/** The wait for the reply to a signing command, in milliseconds. */
constexpr int kSignTimeoutMs = 20000;

/** The state of a device, see DeviceInfo::state. A byte that is not listed is kept as it came from the device. */
enum class DeviceState : uint8_t {
    Uninitialized = 0, /* no secrets yet, see Device::initialize() */
    Ready = 1,
    Resetting = 2,
    Tampered = 3,
    StorageError = 0xFE
};

/** The write protection of the image of a device, see DeviceInfo::protection. */
enum class Protection : uint8_t { None = 0, Soft = 1, Hard = 2, NotAvailable = 0xFF };

/** What a device reports about itself, see Device::info(). */
struct DeviceInfo {
    std::string serial;         /* 16 ASCII characters */
    std::string product;        /* the name of the product for firmware_major, for example "TectroSigner PQ" */
    uint8_t firmware_major = 0; /* identifies the product, see product.h */
    uint8_t firmware_minor = 0; /* a revision of the same product */
    uint8_t protocol_version = 0;
    DeviceState state = DeviceState::Uninitialized;
    Protection protection = Protection::None;
    uint8_t flags = 0; /* 0 on a production unit, see kInfoFlag* */
};

/** Bit 0 of DeviceInfo::flags. It is for internal use and means nothing to an application. */
constexpr uint8_t kInfoFlagInternalUse = 0x01;
/**
 * Set in DeviceInfo::flags when a write or erase of the internal storage failed since power-up. The device works
 * around the failure and clears the bit at the next power-up.
 */
constexpr uint8_t kInfoFlagStorageWriteFailed = 0x08;

/** The sources of random data. The values are plain numbers, the library maps them to the commands of the device. */
enum class RandomSource {
    Entropy, /* the random data of the device, for use in applications */
    Noise,   /* raw noise, for compliance and entropy assessments */
    Noise1,  /* the raw noise of the first source */
    Noise2   /* the raw noise of the second source */
};

/** The three secrets, and the roles that they log in. The values are plain numbers 0 to 2, in this order. */
enum class Role {
    User,  /* the user PIN */
    Admin, /* the admin PIN */
    Reset  /* the reset code */
};

/**
 * Asked for the secret of a role after the library opened a new session and is about to repeat a command that needs
 * that role (see Device::set_relogin_callback). Put the secret into the Secret and return true, or return false (or
 * throw) when there is none.
 */
using ReloginCallback = std::function<bool(Role role, Secret &secret)>;

/**
 * The result of a command that checks a secret. A wrong or blocked secret is returned and not thrown, because the
 * number of tries left matters.
 */
struct LoginResult {
    uint8_t status = 0;        /* 0 accepted, 31 wrong secret, 32 secret blocked */
    uint8_t tries_left = 0xFF; /* 10 minus the counter, 0 when blocked, 0xFF when nothing was checked */

    bool ok() const { return status == 0; }
};

/** The state of a key slot, see SlotInfo::state. A byte that is not listed is kept as it came from the device. */
enum class SlotState : uint8_t { Empty = 0, Active = 1, Damaged = 2 };

/** The algorithm of the key in a slot, see SlotInfo::algorithm. A byte that is not listed is kept as it came. */
enum class SlotAlgorithm : uint8_t { Unknown = 0, MlDsa87 = 1 };

/** One key slot, see Device::list_slots(). */
struct SlotInfo {
    int slot = 0;
    SlotState state = SlotState::Empty;
    bool locked = false;
    SlotAlgorithm algorithm = SlotAlgorithm::Unknown;
    std::string label;
    uint64_t created_unix_seconds = 0; /* as the host gave them when the key was made */
};

/** The result of Device::sign(). */
struct SignResult {
    Bytes signature;  /* 4627 bytes, already verified */
    Bytes public_key; /* 2592 bytes, the key of the slot that the signature was checked against */
};

/**
 * What a Device does when a command fails on the line (the answer was cut off, did not come or was damaged, or the port
 * failed), and when the same happens to the HELLO that opens a session. Only commands that are safe to repeat are
 * repeated, each in a new session. A status of the device is never repeated. The full rules, including what a
 * repeated login costs, are in the section "Retries" of docs/library.md.
 */
struct RetryPolicy {
    int max_tries = 3;   /* all tries counted: 3 is the first try and two repeats, and 1 switches the repeats off */
    int settle_ms = 100; /* the pause before and after the receiver is cleared, before every HELLO */
    int quiet_ms = 300;  /* how long the line must be quiet before the HELLO is sent */
};

/**
 * The counters of a Device since it was created, or since reset_retry_stats(). The first session counts, so a device
 * that never had a failure shows 1 session.
 */
struct RetryStats {
    uint64_t retries = 0;  /* how many times a command or a HELLO was repeated */
    uint64_t sessions = 0; /* how many sessions were opened, the first one included */
};

/** A try that failed and will be repeated, see Device::set_retry_observer(). */
struct RetryEvent {
    uint16_t command = 0; /* the command number, 0 for a HELLO */
    int try_number = 0;   /* the try that failed, 1 for the first */
    int max_tries = 0;
    ErrorKind kind = ErrorKind::NoAnswer;
    std::string message;
};

/** The protocol name of a command number for logs, for example "SIGN_MU", or "command 99" for an unknown one. */
std::string command_name(uint16_t command);

/**
 * A device behind a session, with one method for each command. A secret is 8 to 64 bytes, a slot is 0 to 31 and a
 * label is at most 32 bytes of UTF-8. Anything else throws std::invalid_argument before a byte is sent.
 *
 * Errors that every method can throw: a status of the device other than 0 is thrown as Error(DeviceStatus) with the
 * status byte, except where a method says that it returns it. Error(NoAnswer), Error(Truncated), Error(BadFrame) and
 * IoError mean that no usable answer came, after the repeats of the RetryPolicy. InterruptedError means that the
 * caller asked to stop. The @throws lines of a method name only what is particular to it.
 *
 * Thread safety: every method takes the lock of the device, so one Device can be used from several threads. Commands
 * then run one after the other. The retry observer and the relogin callback run with the lock held and must not call
 * the Device.
 */
class Device {
public:
    ~Device();
    Device(const Device &) = delete;
    Device &operator=(const Device &) = delete;

    /**
   * Opens the first session. A HELLO that fails on the line is repeated as the policy says, and the observer (if
   * any) is told.
   *
   * @param transport  the connection to the device, which must outlive the Device
   * @param key        the device key file
   * @param options    the time limits of the session
   * @param policy     the repeats
   * @param observer   called for each repeat, before it is made
   * @return the device
   * @throws Error(DeviceStatus) when the device refuses the session, for example after a failed self-test
   */
    static std::unique_ptr<Device> open(Transport &transport, const PublicKeyFile &key, SessionOptions options = {},
                                        RetryPolicy policy = {},
                                        std::function<void(const RetryEvent &)> observer = nullptr);

    /** Changes the repeats. They are on by default. */
    void set_retry_policy(const RetryPolicy &policy);

    /** Sets the function that is called for each repeat, before it is made. */
    void set_retry_observer(std::function<void(const RetryEvent &)> observer);

    /** The counters of repeats and of opened sessions. */
    RetryStats retry_stats();

    /**
   * Sets an optional function that logs in again after the library opened a new session for list_slots, public_key, sign_mu or
   * sign, so that the command can be repeated. The library keeps no secret: it asks the function for the secret of
   * the role that the caller used, sends the login, wipes the secret and repeats the command. Without a function the
   * command fails with status 36 (not logged in) and the caller logs in again. Pass an empty function to remove it.
   * See the section "Retries" of docs/library.md.
   */
    void set_relogin_callback(ReloginCallback callback);

    /** Sets the counters of retry_stats() to 0. */
    void reset_retry_stats();

    /* No role needed */

    /**
   * Reads the identity and the state of the device. The product name comes from the major version of the firmware.
   *
   * @throws Error(UnknownModel) when the major version is not in the table of the library: a newer model
   */
    DeviceInfo info();

    /**
   * Runs the health test of the device.
   *
   * @return the status byte, 0 when the device is healthy. It is returned and not thrown.
   */
    uint8_t health_status();

    /**
   * Reads one block of random data.
   *
   * @param source  where the data comes from
   * @return kRandomBlockBytes bytes
   * @throws Error(DeviceStatus) when the device refuses, for example when its health test failed
   */
    Bytes random_block(RandomSource source);

    /**
   * Reads block after block and hands each one to sink, until sink returns false. The lock is taken for each block,
   * so other threads can use the device in between.
   *
   * @param source  where the data comes from
   * @param sink    receives a block, returns false to stop
   * @throws as random_block() when a block fails
   */
    void random_stream(RandomSource source, const std::function<bool(const Bytes &)> &sink);

    /* Secrets */

    /**
   * Logs in with a secret. The login lasts until logout() or the end of the session, and the admin and reset roles
   * also end after about 60 seconds.
   *
   * @param role    the role to log in
   * @param secret  the PIN or the reset code, 8 to 64 bytes
   * @return the status (0, 31 wrong or 32 blocked) and the tries left. A wrong or blocked secret is returned, not
   *         thrown.
   */
    LoginResult login(Role role, ByteView secret);

    /**
   * The same as login(), and the Secret is wiped right after the success, a status or the last try, and on every
   * error. The library holds it only for this call, with its repeats.
   */
    LoginResult login(Role role, Secret &secret);

    /** Ends the logins of the session. */
    void logout();

    /**
   * Sets the three secrets of a device that is Uninitialized.
   *
   * @param user_pin    the user PIN
   * @param admin_pin   the admin PIN
   * @param reset_code  the reset code
   * @throws std::invalid_argument when a secret has the wrong length or two of them are equal
   * @throws Error(DeviceStatus) with status 34 when the device is already set up
   */
    void initialize(ByteView user_pin, ByteView admin_pin, ByteView reset_code);

    /**
   * Changes the user PIN. It needs no role.
   *
   * @param old_pin  the current user PIN
   * @param new_pin  the new user PIN
   * @return the status (0, 31 wrong or 32 blocked) and the tries left
   * @throws std::invalid_argument when a PIN has the wrong length or both are equal
   */
    LoginResult change_pin(ByteView old_pin, ByteView new_pin);

    /**
   * Sets a new user PIN, also when the user PIN is blocked. Needs the admin role.
   *
   * @param new_pin  the new user PIN
   */
    void unblock_user_pin(ByteView new_pin);

    /** Clears a blocked admin PIN. Needs the reset role. */
    void unblock_admin_pin();

    /**
   * Erases every key and every secret, and leaves the device Uninitialized. Needs the reset role, or all secrets
   * blocked, or the state Tampered.
   */
    void factory_reset();

    /* Slots */

    /**
   * Makes an ML-DSA-87 key in an empty slot. The key is locked. Needs the admin role.
   *
   * @param slot                  the slot, 0 to 31
   * @param label                 the label, at most 32 bytes
   * @param created_unix_seconds  the creation time that the device stores
   * @return the signing public key, 2592 bytes
   * @throws Error(DeviceStatus) with status 39 when the slot is not empty
   */
    Bytes generate_key(int slot, const std::string &label, uint64_t created_unix_seconds);

    /**
   * Lists the slots. Needs the user or the admin role.
   *
   * @return 32 entries, one for each slot
   */
    std::vector<SlotInfo> list_slots();

    /**
   * Reads the signing public key of a slot. Needs the user or the admin role.
   *
   * @return the signing public key, 2592 bytes
   * @throws Error(DeviceStatus) with status 38 when the slot is empty
   */
    Bytes public_key(int slot);

    /** Changes the label of a key. Needs the admin role. */
    void set_slot_label(int slot, const std::string &label);

    /**
   * Opens the window in which the key of a slot can be deleted. Needs the admin role.
   *
   * @return the length of the window, in seconds
   */
    int unlock_slot(int slot);

    /**
   * Deletes the key of a slot. Needs the admin role.
   *
   * @throws Error(DeviceStatus) with status 37 when the slot is locked
   */
    void delete_slot(int slot);

    /* Signing needs the user role */

    /**
   * Has the device sign a digest, and does not check the result. Use sign() unless you need this.
   *
   * @param slot  the slot, 0 to 31
   * @param mu    the 64 byte digest, see compute_mu()
   * @return the signature, 4627 bytes
   * @throws std::invalid_argument when mu is not 64 bytes
   */
    Bytes sign_mu(int slot, ByteView mu);

    /**
   * Signs a message with the key in a slot. It reads the signing public key of the slot, computes the digest, has it signed and
   * checks the signature against that key with OpenSSL. A signature that does not verify is never returned.
   *
   * @param slot     the slot, 0 to 31
   * @param message  the data to sign, of any length
   * @param context  an optional context string, at most 255 bytes
   * @return the signature and the signing public key that it was checked against
   * @throws BadSignatureError (kind ErrorKind::BadSignature) when the signature does not verify
   * @throws std::invalid_argument when the context is longer than 255 bytes
   */
    SignResult sign(int slot, ByteView message, ByteView context = ByteView());

private:
    Device(std::unique_ptr<Session> s, Transport &t, const PublicKeyFile &key, SessionOptions o, RetryPolicy p,
           RetryStats st, std::function<void(const RetryEvent &)> obs);
    CommandReply checked(uint16_t cmd, ByteView data = ByteView(), int timeout_ms = 0,
                         Secret *wipe_after_send = nullptr);
    CommandReply run(uint16_t cmd, ByteView data, int timeout_ms, Secret *wipe_after_send = nullptr);
    void reopen();
    void relogin_if_possible(uint16_t cmd);
    void logged_in(Role role);
    Bytes public_key_locked(int slot);

    std::mutex mutex_;
    std::unique_ptr<Session> session_;
    Transport *transport_;
    PublicKeyFile key_;
    SessionOptions options_;
    RetryPolicy policy_;
    RetryStats stats_;
    std::function<void(const RetryEvent &)> observer_;
    bool suspect_ = false; /* the last command failed on the line, so the session is out of step */
    ReloginCallback relogin_;
    bool had_user_ = false, had_admin_ = false; /* which roles the caller logged in with (no secrets) */
    bool login_lost_ =
            false; /* the library opened a new session, so the logins of the caller are gone until the next login */
};

}  // namespace tectrosigner
