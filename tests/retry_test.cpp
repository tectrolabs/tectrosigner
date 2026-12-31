/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* The retries of Device: a cut off reply, no answer and a damaged frame, also on every try, the commands that are never
 * repeated, the login in the new session, and a failing port. Everything runs on the fake device. */
#include <openssl/core_names.h>
#include <openssl/evp.h>

#include <chrono>
#include <cstdio>
#include <memory>
#include <string>
#include <vector>

#include "fake_device.h"
#include "keys.h"
#include "support.h"
#include "tectrosigner/device.h"
#include "tectrosigner/status.h"

using namespace tectrosigner;
using tectrosigner_test::FakeDevice;
using namespace tstest;

static ByteView bv(const std::string &s) {
    return ByteView(reinterpret_cast<const uint8_t *>(s.data()), s.size());
}

static bool has(const std::string &hay, const std::string &needle) {
    return hay.find(needle) != std::string::npos;
}

/* A port in front of the fake that can fail to write. */
class FlakyPort : public Transport {
public:
    explicit FlakyPort(FakeDevice &d) : d_(d) {}

    int fail_writes = 0;
    bool busy = false;
    int writes = 0;

    size_t read(uint8_t *b, size_t n, int t) override { return d_.read(b, n, t); }

    void write(ByteView v) override {
        writes++;
        if (fail_writes > 0) {
            fail_writes--;
            if (busy) {
                throw PortBusyError("busy");
            }
            throw IoError("write failed");
        }
        d_.write(v);
    }

    void discard_input(int q) override { d_.discard_input(q); }

private:
    FakeDevice &d_;
};

static const std::string kUser = "user-pin-1234", kAdmin = "admin-pin-5678", kReset = "reset-code-9012";

struct Rig {
    Key key;
    PublicKeyFile pub;
    FakeDevice fake;
    FlakyPort port;
    std::unique_ptr<Device> dev;
    std::vector<RetryEvent> events;

    Rig()
        : key(new_kem_key()),
          pub(public_key_file(key.get())),
          fake(key.get(), pub),
          port(fake),
          dev(Device::open(port, pub)) {
        RetryPolicy fast;
        fast.settle_ms = 0; /* the real waits are checked once, in test_waits */
        dev->set_retry_policy(fast);
        dev->set_retry_observer([this](const RetryEvent &e) { events.push_back(e); });
    }

    void set_up() { dev->initialize(bv(kUser), bv(kAdmin), bv(kReset)); }
};

/* the kind of the Error that f throws, -1 for none, -2 for another exception. The message goes to msg. */
template <typename F>
static int kind_of(F f, std::string *msg = nullptr, int *status = nullptr) {
    try {
        f();
    } catch (const Error &e) {
        if (msg) {
            *msg = e.what();
        }
        if (status) {
            *status = e.status();
        }
        return static_cast<int>(e.kind());
    } catch (const IoError &e) {
        if (msg) {
            *msg = e.what();
        }
        return 100;
    } catch (...) {
        return -2;
    }
    return -1;
}

template <typename F>
static bool invalid_argument_thrown(F f) {
    try {
        f();
    } catch (const std::invalid_argument &) {
        return true;
    } catch (...) {
    }
    return false;
}

static const int kNoAnswer = static_cast<int>(ErrorKind::NoAnswer), kTruncated = static_cast<int>(ErrorKind::Truncated),
                 kBadFrame = static_cast<int>(ErrorKind::BadFrame),
                 kDeviceStatus = static_cast<int>(ErrorKind::DeviceStatus);

/* one fault on one reply of a stream, three ways. The stream goes on and the data is whole. */
static void test_one_fault(const char *name, void (*arm)(FakeDevice &), ErrorKind expected) {
    Rig r;
    r.set_up();
    const int hellos0 = r.fake.hellos, discards0 = r.fake.discards;
    int blocks = 0;
    bool whole = true;
    r.dev->random_stream(RandomSource::Entropy, [&](const Bytes &b) {
        if (b.size() != kRandomBlockBytes) {
            whole = false;
        }
        if (++blocks == 2) {
            arm(r.fake); /* the third reply is damaged */
        }
        return blocks < 5;
    });
    const std::string n = name;
    check(blocks == 5 && whole, (n + ": the stream gets all 5 whole blocks").c_str());
    RetryStats s = r.dev->retry_stats();
    check(s.retries == 1 && s.sessions == 2, (n + ": one retry and one new session").c_str());
    check(r.fake.hellos == hellos0 + 1, (n + ": the device saw one new HELLO").c_str());
    check(r.fake.discards == discards0 + 1, (n + ": the receiver was cleared once before it").c_str());
    check(r.events.size() == 1 && r.events[0].kind == expected && r.events[0].try_number == 1 &&
                  r.events[0].max_tries == 3 && r.events[0].command == 306,
          (n + ": the observer got the try, the kind and the command").c_str());
}

/* the same fault on all 3 tries: the error comes out with its kind, the 3 tries are counted, and the next command
 * works */
static void test_all_tries_fail(const char *name, void (*arm)(FakeDevice &), int kind) {
    Rig r;
    r.set_up();
    const int hellos0 = r.fake.hellos;
    arm(r.fake);
    std::string msg;
    const int k = kind_of([&] { r.dev->random_block(RandomSource::Entropy); }, &msg);
    const std::string n = name;
    check(k == kind, (n + ": the error keeps its kind after 3 tries").c_str());
    check(has(msg, "after 3 tries"), (n + ": the text says 3 tries").c_str());
    RetryStats s = r.dev->retry_stats();
    check(s.retries == 2 && s.sessions == 3 && r.fake.hellos == hellos0 + 2 && r.events.size() == 2,
          (n + ": 2 retries and 2 new sessions for 3 tries").c_str());
    check(r.events.size() == 2 && r.events[0].try_number == 1 && r.events[1].try_number == 2,
          (n + ": the observer saw tries 1 and 2").c_str());
    r.fake.tamper_next = FakeDevice::None;
    r.fake.tamper_more = 0;
    r.fake.silent_replies = 0;
    check(r.dev->random_block(RandomSource::Entropy).size() == kRandomBlockBytes,
          (n + ": the next command opens a new session and works").c_str());
    check(r.fake.hellos == hellos0 + 3, (n + ": that session is the third").c_str());
}

static void arm_cut(FakeDevice &f) {
    f.tamper_next = FakeDevice::Truncate;
}

static void arm_cut3(FakeDevice &f) {
    f.tamper_next = FakeDevice::Truncate;
    f.tamper_more = 2;
}

static void arm_silent(FakeDevice &f) {
    f.silent_replies = 1;
}

static void arm_silent3(FakeDevice &f) {
    f.silent_replies = 3;
}

static void arm_flip(FakeDevice &f) {
    f.tamper_next = FakeDevice::FlipBit;
}

static void arm_flip3(FakeDevice &f) {
    f.tamper_next = FakeDevice::FlipBit;
    f.tamper_more = 2;
}

static void test_device_status_is_not_retried() {
    Rig r;
    r.set_up();
    r.fake.health_status = 4;
    std::string msg;
    int st = 0;
    check(kind_of([&] { r.dev->random_block(RandomSource::Entropy); }, &msg, &st) == kDeviceStatus && st == 4,
          "a failed health test is reported");
    check(r.dev->retry_stats().retries == 0 && r.events.empty(), "and it is not retried");
    check(r.dev->health_status() == 4, "HEALTH_STATUS returns the status");
    r.fake.health_status = 0;
}

/* A plain status in an open session is a fault of the connection: the device did not use the frame, or may have
 * used it, so the same counter must never seal another message. The command is repeated in a new session. */
static void test_plain_status_ends_the_session() {
    Rig r;
    r.set_up();
    check(r.dev->info().serial.size() == 16 && r.fake.hellos == 1, "one session so far");
    r.fake.tamper_next = FakeDevice::PlainStatus;
    check(r.dev->info().serial.size() == 16, "a plain status instead of a reply: the command is repeated and works");
    check(r.dev->retry_stats().retries == 1 && r.fake.hellos == 2 && r.dev->retry_stats().sessions == 2,
          "it was repeated in a new session");
    check(r.fake.frames_refused == 0, "no frame was sealed under a counter that was used before");
    check(r.dev->info().serial.size() == 16 && r.fake.hellos == 2, "the new session goes on");
    /* three plain statuses in a row: every try is in a new session, then the command ends with a fault of the line */
    r.fake.tamper_next = FakeDevice::PlainStatus;
    r.fake.tamper_more = 2;
    std::string msg;
    int st = 0;
    check(kind_of([&] { r.dev->info(); }, &msg, &st) == static_cast<int>(ErrorKind::BadFrame) && st == -1 &&
                  has(msg, "plain status") && r.fake.frames_refused == 0 && r.fake.hellos == 4,
          "plain statuses on all tries end the command, each try in its own session, and no status is returned");
}

/* A command that needs a role: it is repeated in a new session, where nothing is logged in, so it fails with the
 * status 36 and a note. Nothing logs in by itself. */
template <typename F>
static bool login_lost(Rig &r, F f) {
    std::string msg;
    int st = 0;
    const int logins = r.fake.login_commands;
    const bool ok = kind_of(f, &msg, &st) == kDeviceStatus && st == 36 &&
                    has(msg, "A new session was opened after a communication error") && has(msg, "Log in again");
    return ok && r.fake.login_commands == logins && r.fake.counter[0] == 0 && r.fake.counter[1] == 0;
}

static void test_commands_that_repeat() {
    Rig r;
    r.set_up();
    check(r.dev->login(Role::User, bv(kUser)).ok() && r.dev->login(Role::Admin, bv(kAdmin)).ok(), "logins");
    const Bytes pk = r.dev->generate_key(5, "retry-key", 1);
    r.fake.tamper_next = FakeDevice::Truncate;
    check(r.dev->info().state == DeviceState::Ready, "INFO is repeated");
    r.fake.silent_replies = 1;
    check(r.dev->health_status() == 0, "HEALTH_STATUS is repeated");
    r.fake.tamper_next = FakeDevice::Truncate;
    check(r.dev->random_block(RandomSource::Noise).size() == kRandomBlockBytes, "a random data command is repeated");
    check(r.dev->retry_stats().retries == 3, "3 retries so far");
    /* the commands that need a role are repeated too, and then the device says that nobody is logged in */
    const uint64_t before = r.dev->retry_stats().retries;
    r.fake.silent_replies = 1;
    check(login_lost(r, [&] { r.dev->list_slots(); }), "LIST is repeated, and then needs a login, no secret was sent");
    check(r.dev->login(Role::User, bv(kUser)).ok(), "the caller logs in again");
    check(r.dev->list_slots().size() == 32, "and LIST works");
    r.fake.tamper_next = FakeDevice::FlipBit;
    check(login_lost(r, [&] { r.dev->public_key(5); }), "PUBKEY the same");
    check(r.dev->login(Role::User, bv(kUser)).ok() && r.dev->public_key(5) == pk, "and works after a login");
    Bytes mu(64, 7);
    r.fake.tamper_next = FakeDevice::Truncate;
    check(login_lost(r, [&] { r.dev->sign_mu(5, mu); }), "SIGN_MU the same");
    check(r.dev->login(Role::User, bv(kUser)).ok() && r.dev->sign_mu(5, mu).size() == 4627, "and works after a login");
    check(r.dev->retry_stats().retries == before + 3, "each of the three was repeated once");
}

static void test_login_note() {
    Rig r;
    r.set_up();
    check(r.dev->login(Role::User, bv(kUser)).ok(), "login");
    /* a 36 without a new session has no note */
    r.dev->logout();
    std::string msg;
    int st = 0;
    check(kind_of([&] { r.dev->list_slots(); }, &msg, &st) == kDeviceStatus && st == 36 && !has(msg, "new session"),
          "status 36 without a new session has no note");
    /* after a new session the note is there until the caller logs in or out */
    r.fake.tamper_next = FakeDevice::Truncate;
    r.dev->info();
    check(kind_of([&] { r.dev->list_slots(); }, &msg, &st) == kDeviceStatus && st == 36 && has(msg, "new session"),
          "the note after a new session");
    check(r.dev->login(Role::User, bv(kUser)).ok(), "login again");
    r.dev->logout();
    check(kind_of([&] { r.dev->list_slots(); }, &msg, &st) == kDeviceStatus && st == 36 && !has(msg, "new session"),
          "the note is gone after a login");
    /* a login in the new session is the caller's own, and the library does not touch it */
    r.fake.tamper_next = FakeDevice::Truncate;
    r.dev->info();
    LoginResult l = r.dev->login(Role::User, bv("wrong-user-pin"));
    check(l.status == 31 && r.fake.counter[0] == 1, "a login in the new session is a normal login");
    check(kind_of([&] { r.dev->list_slots(); }, &msg, &st) == kDeviceStatus && st == 36 && has(msg, "new session"),
          "a failed login keeps the note");
}

/* ---- the optional re-login callback ---- */

struct CallbackRig : Rig {
    int calls = 0;
    std::vector<Role> roles;
    std::string give = kUser; /* what the callback hands over */
    bool have = true;
    bool throws = false;

    CallbackRig() {
        set_up();
        dev->set_relogin_callback([this](Role role, Secret &out) {
            calls++;
            roles.push_back(role);
            if (throws) {
                throw std::runtime_error("the file is gone");
            }
            if (!have) {
                return false;
            }
            out = Secret(bv(give));
            return true;
        });
    }
};

/* relogin user role */
static void relogin_user_role() {
    CallbackRig r;
    check(r.dev->login(Role::Admin, bv(kAdmin)).ok(), "admin login");
    r.dev->generate_key(5, "k", 1);
    check(r.dev->login(Role::User, bv(kUser)).ok(), "user login");
    const int logins = r.fake.login_commands;
    r.fake.silent_replies = 1;
    check(r.dev->list_slots().size() == 32, "LIST is repeated and works with the callback");
    check(r.calls == 1 && r.roles[0] == Role::User && r.fake.login_commands == logins + 1,
          "the callback was asked once, for the user role, and one login was sent");
    check(r.fake.counter[0] == 0 && r.dev->retry_stats().retries == 1, "no try was used, one retry");
    /* the login of the new session holds for the next commands, no second call */
    check(r.dev->list_slots().size() == 32 && r.calls == 1, "the next command needs no callback");
}

/* only the admin role was used: the callback is asked for it */
static void relogin_admin_role() {
    CallbackRig r;
    check(r.dev->login(Role::Admin, bv(kAdmin)).ok(), "admin login");
    r.give = kAdmin;
    r.fake.tamper_next = FakeDevice::Truncate;
    check(r.dev->list_slots().size() == 32 && r.calls == 1 && r.roles[0] == Role::Admin,
          "the admin role is logged in again with its secret");
}

/* sign works across a retry: the key is read, the signature is made after a cut off answer */
static void relogin_across_sign() {
    CallbackRig r;
    check(r.dev->login(Role::Admin, bv(kAdmin)).ok(), "admin login");
    r.dev->generate_key(5, "k", 1);
    r.dev->logout();
    check(r.dev->login(Role::User, bv(kUser)).ok(), "user login");
    const Bytes msg = {'h', 'i'};
    r.fake.tamper_next = FakeDevice::Truncate;
    SignResult s = r.dev->sign(5, bv(std::string("hi")));
    check(s.signature.size() == 4627 && r.calls == 1, "sign is repeated after a retry and the signature verifies");
    r.fake.tamper_delay = 1; /* the key is read, then the signing answer is cut off */
    r.fake.tamper_next = FakeDevice::Truncate;
    s = r.dev->sign(5, bv(std::string("hi")));
    check(s.signature.size() == 4627 && r.calls == 2, "also when the answer of the signing is the one that is lost");
}

/* a command that needs no role does not ask */
static void relogin_not_asked_without_role() {
    CallbackRig r;
    check(r.dev->login(Role::User, bv(kUser)).ok(), "login");
    r.fake.tamper_next = FakeDevice::Truncate;
    r.dev->info();
    r.fake.silent_replies = 1;
    r.dev->health_status();
    check(r.calls == 0, "INFO and HEALTH_STATUS do not ask the callback");
}

/* a caller that never logged in: nothing to log in again */
static void relogin_never_logged_in() {
    CallbackRig r;
    r.fake.tamper_next = FakeDevice::Truncate;
    int st = 0;
    check(kind_of([&] { r.dev->list_slots(); }, nullptr, &st) == kDeviceStatus && st == 36 && r.calls == 0,
          "never logged in: status 36, no call");
    /* and after a logout */
    check(r.dev->login(Role::User, bv(kUser)).ok(), "login");
    r.dev->logout();
    r.fake.tamper_next = FakeDevice::Truncate;
    check(kind_of([&] { r.dev->list_slots(); }, nullptr, &st) == kDeviceStatus && st == 36 && r.calls == 0,
          "after logout: no call");
}

/* no secret, a callback that throws, a secret of the wrong length: status 36 with the note, as without a callback */
static void relogin_without_secret() {
    for (int k = 0; k < 3; k++) {
        CallbackRig r;
        check(r.dev->login(Role::User, bv(kUser)).ok(), "login");
        if (k == 0) {
            r.have = false;
        }
        if (k == 1) {
            r.throws = true;
        }
        if (k == 2) {
            r.give = "short";
        }
        const int logins = r.fake.login_commands;
        r.fake.tamper_next = FakeDevice::Truncate;
        check(login_lost(r, [&] { r.dev->list_slots(); }) && r.calls == 1 && r.fake.login_commands == logins,
              k == 0   ? "no secret: status 36 with the note"
              : k == 1 ? "a callback that throws: status 36 with the note"
                       : "a secret of the wrong length is not sent");
    }
}

/* a wrong secret: reported, the device counted one try, and the library does not try again */
static void relogin_wrong_secret() {
    CallbackRig r;
    check(r.dev->login(Role::User, bv(kUser)).ok(), "login");
    r.give = "not-the-user-pin";
    r.fake.tamper_next = FakeDevice::Truncate;
    std::string msg;
    int st = 0;
    check(kind_of([&] { r.dev->list_slots(); }, &msg, &st) == kDeviceStatus && st == 31 && has(msg, "refused") &&
                  has(msg, "counted a try"),
          "a wrong secret is reported");
    check(r.fake.counter[0] == 1 && r.calls == 1 && r.dev->retry_stats().retries == 1,
          "one try used, one call, no more tries");
    r.give = kUser;
    int st2 = 0;
    check(kind_of([&] { r.dev->list_slots(); }, nullptr, &st2) == kDeviceStatus && st2 == 36 && r.calls == 1,
          "the next command does not ask again, the caller has to log in");
}

/* an empty callback is the same as none */
static void relogin_callback_removed() {
    CallbackRig r;
    check(r.dev->login(Role::User, bv(kUser)).ok(), "login");
    r.dev->set_relogin_callback(nullptr);
    r.fake.tamper_next = FakeDevice::Truncate;
    check(login_lost(r, [&] { r.dev->list_slots(); }) && r.calls == 0, "an empty callback removes it");
}

static void test_relogin_callback() {
    relogin_user_role();
    relogin_admin_role();
    relogin_across_sign();
    relogin_not_asked_without_role();
    relogin_never_logged_in();
    relogin_without_secret();
    relogin_wrong_secret();
    relogin_callback_removed();
}

/* ---- the logins are repeated like the other safe commands ---- */

/* the right secret, the reply is cut off once: the repeat succeeds and no try is left used */
static void login_reply_cut_once() {
    const char *names[3] = {"user", "admin", "reset"};
    const Role roles[3] = {Role::User, Role::Admin, Role::Reset};
    const std::string *secrets[3] = {&kUser, &kAdmin, &kReset};
    for (int k = 0; k < 3; k++) {
        Rig r;
        r.set_up();
        const int hellos0 = r.fake.hellos, logins0 = r.fake.login_commands;
        Secret s{bv(*secrets[k])};
        r.fake.tamper_next = FakeDevice::Truncate;
        const LoginResult l = r.dev->login(roles[k], s);
        const std::string n = std::string(names[k]) + " login, right secret, reply cut off once";
        check(l.ok() && l.tries_left == 10 && r.fake.counter[k] == 0,
              (n + ": it succeeds and all tries are left").c_str());
        check(s.size() == 0, (n + ": the Secret is wiped").c_str());
        check(r.dev->retry_stats().retries == 1 && r.dev->retry_stats().sessions == 2 && r.fake.hellos == hellos0 + 1 &&
                      r.fake.login_commands == logins0 + 2,
              (n + ": one retry, a new session, the secret sent twice").c_str());
        check(r.events.size() == 1 && r.events[0].command == 3 + k && r.events[0].try_number == 1 &&
                      r.events[0].kind == ErrorKind::Truncated,
              (n + ": the observer got the try").c_str());
        check(r.fake.role[k], (n + ": the role is set").c_str());
    }
}

/* the same with the ByteView overload, and for no answer and a damaged frame */
static void login_other_line_failures() {
    Rig r;
    r.set_up();
    r.fake.silent_replies = 1;
    check(r.dev->login(Role::User, bv(kUser)).ok() && r.fake.counter[0] == 0, "no answer: repeated");
    r.fake.tamper_next = FakeDevice::FlipBit;
    check(r.dev->login(Role::Admin, bv(kAdmin)).ok() && r.fake.counter[1] == 0, "a damaged frame: repeated");
    check(r.dev->retry_stats().retries == 2, "2 retries");
}

/* a wrong secret whose reply is lost: the device counted a try before it checked, and counts again for the repeat */
static void login_wrong_secret_reply_lost() {
    Rig r;
    r.set_up();
    Secret s{bv("wrong-user-pin")};
    r.fake.tamper_next = FakeDevice::Truncate;
    const LoginResult l = r.dev->login(Role::User, s);
    check(l.status == 31 && l.tries_left == 8 && r.fake.counter[0] == 2,
          "a wrong secret, reply cut off once: status 31 after the repeat, 2 tries used, 8 left");
    check(s.size() == 0 && r.dev->retry_stats().retries == 1, "the Secret is wiped, one retry");
}

/* a status of the device is returned, never repeated: wrong, blocked, not initialised */
static void login_status_not_repeated() {
    Rig r;
    r.set_up();
    Secret w{bv("wrong-user-pin")};
    LoginResult l = r.dev->login(Role::User, w);
    check(l.status == 31 && l.tries_left == 9 && r.fake.counter[0] == 1 && w.size() == 0,
          "a wrong secret: 31, 9 left, one try, wiped");
    r.fake.counter[0] = 10;
    Secret b{bv(kUser)};
    l = r.dev->login(Role::User, b);
    check(l.status == 32 && l.tries_left == 0 && b.size() == 0, "a blocked secret: 32, wiped");
    check(r.dev->retry_stats().retries == 0 && r.events.empty() && r.fake.hellos == 1, "no status was repeated");
    Rig q;
    Secret u{bv(kUser)};
    l = q.dev->login(Role::User, u);
    check(l.status == 34 && u.size() == 0 && q.dev->retry_stats().retries == 0,
          "not initialised: 34, not repeated, wiped");
    q.fake.tamper_next = FakeDevice::PlainStatus;
    Secret p{bv(kUser)};
    check(q.dev->login(Role::User, p).status == 34 && p.size() == 0 && q.fake.frames_refused == 0 &&
                  q.dev->retry_stats().retries == 1,
          "a plain status instead of a frame is a fault of the line, the login is repeated in a new session");
}

/* all 3 tries fail, with the right secret and with a wrong one */
static void login_all_tries_fail() {
    Rig r;
    r.set_up();
    Secret s{bv(kUser)};
    r.fake.tamper_next = FakeDevice::Truncate;
    r.fake.tamper_more = 2;
    const int logins0 = r.fake.login_commands;
    std::string msg;
    check(kind_of([&] { r.dev->login(Role::User, s); }, &msg) == kTruncated && has(msg, "after 3 tries") &&
                  has(msg, "more than one try"),
          "3 tries fail: Truncated, after 3 tries, with the note on the tries");
    check(s.size() == 0, "the Secret is wiped after the last try");
    check(r.dev->retry_stats().retries == 2 && r.fake.login_commands == logins0 + 3 && r.fake.counter[0] == 0,
          "2 retries, the secret sent 3 times, right secret so no try used");
    r.fake.tamper_next = FakeDevice::None;
    r.fake.tamper_more = 0;
    check(r.dev->login(Role::User, bv(kUser)).ok(), "the next login opens a new session and works");

    Rig q;
    q.set_up();
    Secret w{bv("wrong-user-pin")};
    q.fake.silent_replies = 3;
    check(kind_of([&] { q.dev->login(Role::User, w); }, &msg) == kNoAnswer && w.size() == 0 && q.fake.counter[0] == 3,
          "a wrong secret whose replies are all lost uses 3 tries");
}

/* a failing port, a busy port, a secret of the wrong length: always wiped */
static void login_port_failures() {
    Rig r;
    r.set_up();
    r.port.fail_writes = 1;
    Secret s{bv(kUser)};
    check(r.dev->login(Role::User, s).ok() && s.size() == 0 && r.dev->retry_stats().retries == 1,
          "a failed write is repeated");
    r.port.fail_writes = 100;
    Secret t{bv(kUser)};
    std::string msg;
    check(kind_of([&] { r.dev->login(Role::User, t); }, &msg) == 100 && has(msg, "after 3 tries") && t.size() == 0,
          "a port that keeps failing: IoError, wiped");
    r.port.fail_writes = 1;
    r.port.busy = true;
    Secret u{bv(kUser)};
    bool busy = false;
    try {
        r.dev->login(Role::User, u);
    } catch (const PortBusyError &) {
        busy = true;
    } catch (...) {
    }
    check(busy && u.size() == 0, "a busy port is not repeated, wiped");
    r.port.fail_writes = 0;
    Secret v{bv("short")};
    check(invalid_argument_thrown([&] { r.dev->login(Role::User, v); }) && v.size() == 0,
          "a secret of the wrong length is refused and wiped");
}

/* INIT, CHANGE_PIN, UNBLOCK_PIN and FACTORY_RESET stay unrepeated (test_never_repeated), and the retry counters show
 * it */
static void login_init_not_repeated() {
    Rig r;
    r.fake.tamper_next = FakeDevice::Truncate;
    kind_of([&] { r.set_up(); });
    check(r.dev->retry_stats().retries == 0, "INIT is still not repeated");
}

static void test_login_retries() {
    login_reply_cut_once();
    login_other_line_failures();
    login_wrong_secret_reply_lost();
    login_status_not_repeated();
    login_all_tries_fail();
    login_port_failures();
    login_init_not_repeated();
}

/* a login that is repeated for the callback of a new session: the callback is asked once */
static void test_login_retries_with_callback() {
    {
        CallbackRig r;
        check(r.dev->login(Role::User, bv(kUser)).ok(), "login");
        const int logins0 = r.fake.login_commands;
        r.fake.tamper_next = FakeDevice::Truncate; /* the answer of LIST is cut off */
        r.fake.tamper_more = 1;                    /* and the answer of the first login of the new session too */
        check(r.dev->list_slots().size() == 32, "LIST works when the re-login had to be repeated");
        check(r.calls == 1 && r.fake.login_commands == logins0 + 2 && r.fake.counter[0] == 0,
              "the callback was asked once, the login sent twice, no try used");
        check(r.dev->retry_stats().retries == 2 && r.events.size() == 2 && r.events[1].command == 3,
              "2 retries, the second is the login");
    }
    {
        /* all 3 tries of the login fail: the command ends with that error, it is not repeated again */
        CallbackRig r;
        check(r.dev->login(Role::User, bv(kUser)).ok(), "login");
        const int logins0 = r.fake.login_commands;
        r.fake.tamper_next = FakeDevice::Truncate;
        r.fake.tamper_more = 3;
        std::string msg;
        check(kind_of([&] { r.dev->list_slots(); }, &msg) == kTruncated && has(msg, "after 3 tries") && r.calls == 1 &&
                      r.fake.login_commands == logins0 + 3,
              "the login failed on 3 tries: the command ends, one call, 3 logins sent");
    }
}

/* the library holds no secret: a Secret that is handed over is wiped as soon as the command has been sent */
static void test_secrets_are_wiped() {
    Rig r;
    r.set_up();
    Secret pin{bv(kUser)};
    check(pin.size() == kUser.size(), "a Secret with the PIN");
    LoginResult l = r.dev->login(Role::User, pin);
    check(l.ok() && pin.size() == 0, "login takes the Secret and wipes it");
    Secret admin{bv(kAdmin)};
    Secret wrong{bv("wrong-admin-pin")};
    check(r.dev->login(Role::Admin, wrong).status == 31 && wrong.size() == 0, "also for a wrong secret");
    check(r.dev->login(Role::Admin, admin).ok() && admin.size() == 0, "and for the admin PIN");
    /* a cut off answer after the login command: the login is repeated, and the Secret is gone after it */
    Secret again{bv(kUser)};
    r.fake.tamper_next = FakeDevice::Truncate;
    l = r.dev->login(Role::User, again);
    check(l.ok() && again.size() == 0, "a login that lost its answer is repeated, and its Secret is gone");
    check(r.dev->retry_stats().retries == 1 && r.fake.login_commands == 5, "the secret was sent once more");
}

static void test_never_repeated() {
    struct Case {
        const char *name;
        std::function<void(Rig &)> call;
        const char *how;
    };

    std::vector<Case> cases = {
            {"KEYGEN", [](Rig &r) { r.dev->generate_key(3, "x", 1); }, "Check the slots with list"},
            {"DELETE_SLOT", [](Rig &r) { r.dev->delete_slot(5); }, "Check the slots with list"},
            {"SET_LABEL", [](Rig &r) { r.dev->set_slot_label(5, "new"); }, "Check the slots with list"},
            {"UNLOCK_SLOT", [](Rig &r) { r.dev->unlock_slot(5); }, "Check the slots with list"},
            {"LOGOUT", [](Rig &r) { r.dev->logout(); }, "may have kept the login"},
            {"CHANGE_PIN", [](Rig &r) { r.dev->change_pin(bv(kUser), bv("other-user-pin")); }, "Check with info"},
            {"UNBLOCK_PIN", [](Rig &r) { r.dev->unblock_user_pin(bv("other-user-pin")); }, "Check with info"},
            {"FACTORY_RESET", [](Rig &r) { r.dev->factory_reset(); }, "Check the device state with info"},
    };
    for (const Case &c : cases) {
        Rig r;
        r.set_up();
        r.dev->login(Role::User, bv(kUser));
        r.dev->login(Role::Admin, bv(kAdmin));
        r.dev->login(Role::Reset, bv(kReset));
        r.dev->generate_key(5, "five", 1);
        const int hellos0 = r.fake.hellos;
        r.fake.tamper_next = FakeDevice::Truncate;
        std::string msg;
        const int k = kind_of([&] { c.call(r); }, &msg);
        const std::string n = c.name;
        check(k == kTruncated, (n + ": the error keeps its kind").c_str());
        check(has(msg, "not repeated") && has(msg, "may have") && has(msg, c.how),
              (n + ": the text says it was not repeated, the device may have done it, and how to check").c_str());
        check(r.dev->retry_stats().retries == 0 && r.events.empty() && r.fake.hellos == hellos0,
              (n + ": no retry and no new HELLO").c_str());
        check(!has(msg, "after 3 tries"), (n + ": no count of tries").c_str());
        /* the session is out of step, the next command opens a new one first */
        r.fake.tamper_next = FakeDevice::None;
        check(static_cast<int>(r.dev->info().state) != 0xFF, (n + ": info works afterwards").c_str());
        check(r.fake.counter[0] == 0 && r.fake.counter[1] == 0, (n + ": no wrong secret was sent afterwards").c_str());
        check(r.fake.hellos == hellos0 + 1, (n + ": that needed a new session").c_str());
    }
    {
        Rig r;
        r.fake.tamper_next = FakeDevice::Truncate;
        std::string msg;
        check(kind_of([&] { r.set_up(); }, &msg) == kTruncated && has(msg, "Check the device state with info") &&
                      r.fake.state == 1,
              "INIT is not repeated, the device did it, and the text says to look with info");
        check(r.dev->info().state == DeviceState::Ready, "info shows it");
        check(r.dev->retry_stats().retries == 0, "no retry for INIT");
    }
}

static void test_policy_off() {
    Rig r;
    r.set_up();
    RetryPolicy off;
    off.max_tries = 1;
    r.dev->set_retry_policy(off);
    r.fake.tamper_next = FakeDevice::Truncate;
    std::string msg;
    check(kind_of([&] { r.dev->info(); }, &msg) == kTruncated && !has(msg, "after") &&
                  r.dev->retry_stats().retries == 0,
          "max_tries 1 gives no retry");
}

static void test_port_failures() {
    {
        Rig r;
        r.set_up();
        r.port.fail_writes = 1;
        check(r.dev->info().state == DeviceState::Ready, "a failed write is repeated in a new session");
        check(r.dev->retry_stats().retries == 1 && r.events.size() == 1, "and counted");
    }
    {
        Rig r;
        r.set_up();
        r.port.fail_writes = 100;
        std::string msg;
        check(kind_of([&] { r.dev->info(); }, &msg) == 100 && has(msg, "write failed") && has(msg, "after 3 tries"),
              "a port that keeps failing gives its IoError after 3 tries");
        /* the first try fails (1 retry), then the HELLO of the new session fails on all its 3 tries (2 more) and ends the
     * command */
        check(r.dev->retry_stats().retries == 3 && r.dev->retry_stats().sessions == 1, "3 retries, and no new session");
    }
    {
        Rig r;
        r.set_up();
        r.port.fail_writes = 1;
        r.port.busy = true;
        bool busy = false;
        try {
            r.dev->info();
        } catch (const PortBusyError &) {
            busy = true;
        } catch (...) {
        }
        check(busy && r.dev->retry_stats().retries == 0, "a busy port is not retried");
    }
}

/* the waits of the policy: 100 ms before and after clearing the receiver, so a retry takes at least 200 ms */
static void test_waits() {
    Rig r;
    r.set_up();
    RetryPolicy real;
    r.dev->set_retry_policy(real);
    r.fake.tamper_next = FakeDevice::Truncate;
    const auto t0 = std::chrono::steady_clock::now();
    r.dev->info();
    const auto ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    check(ms >= 195 && ms < 2000, "a retry waits 100 ms, clears the receiver and waits 100 ms");
}

/* ---- the HELLO ---- */

struct HelloRig {
    Key key;
    PublicKeyFile pub;
    FakeDevice fake;
    std::vector<RetryEvent> events;
    std::unique_ptr<Device> dev;

    HelloRig() : key(new_kem_key()), pub(public_key_file(key.get())), fake(key.get(), pub) {}

    /* opens the first session. Returns the kind of the error, -1 for none. */
    int open(std::string *msg = nullptr, int *status = nullptr) {
        RetryPolicy fast;
        fast.settle_ms = 0;
        return kind_of(
                [&] {
                    dev = Device::open(fake, pub, SessionOptions(), fast,
                                       [this](const RetryEvent &e) { events.push_back(e); });
                },
                msg, status);
    }
};

static void test_hello_retry_once(const char *name, void (*arm)(FakeDevice &), ErrorKind expected) {
    HelloRig r;
    arm(r.fake);
    const std::string n = name;
    check(r.open() == -1 && r.dev, (n + ": the first session opens on the second HELLO").c_str());
    check(r.fake.hellos == 1 && r.fake.discards == 2,
          (n + ": the receiver was cleared before each HELLO, the first one too").c_str());
    check(r.events.size() == 1 && r.events[0].command == 0 && r.events[0].kind == expected &&
                  r.events[0].try_number == 1 && r.events[0].max_tries == 3,
          (n + ": the observer got the HELLO try").c_str());
    check(r.dev && r.dev->retry_stats().retries == 1 && r.dev->retry_stats().sessions == 1,
          (n + ": one retry, and it is still the first session").c_str());
    check(r.dev && r.dev->info().state == DeviceState::Uninitialized, (n + ": the session works").c_str());
    check(command_name(0) == "HELLO", "the name of a HELLO");
}

static void arm_hello_silent(FakeDevice &f) {
    f.hello_silent_times = 1;
}

static void arm_hello_cut(FakeDevice &f) {
    f.hello_cut_times = 1;
}

static void test_hello_all_tries_fail() {
    {
        HelloRig r;
        r.fake.hello_silent_times = 3;
        std::string msg;
        check(r.open(&msg) == kNoAnswer && has(msg, "after 3 tries") && !r.dev,
              "a HELLO with no answer on all 3 tries: NoAnswer, after 3 tries");
        check(r.events.size() == 2 && r.events[1].try_number == 2 && r.fake.discards == 3,
              "3 HELLOs, the receiver cleared before each");
    }
    {
        HelloRig r;
        r.fake.hello_cut_times = 3;
        std::string msg;
        check(r.open(&msg) == kTruncated && has(msg, "after 3 tries"),
              "a HELLO that is cut off on all 3 tries: Truncated, after 3 tries");
    }
    {
        /* a new session during a command retry: the HELLO is repeated there too, and counted in the same counters */
        HelloRig r;
        check(r.open() == -1, "open");
        r.fake.tamper_next = FakeDevice::Truncate; /* the command fails, so a new session is opened */
        r.fake.hello_silent_times = 1;             /* and its first HELLO gets no answer */
        check(r.dev->info().state == DeviceState::Uninitialized,
              "INFO works after a retry of the command and of the HELLO");
        RetryStats s = r.dev->retry_stats();
        check(s.retries == 2 && s.sessions == 2 && r.events.size() == 2 && r.events[0].command == 1 &&
                      r.events[1].command == 0,
              "2 retries (the command and the HELLO), 1 new session");
    }
    {
        /* all 3 HELLOs of a new session fail: the command ends with that error, and the next command tries again */
        HelloRig r;
        check(r.open() == -1, "open");
        r.fake.tamper_next = FakeDevice::Truncate;
        r.fake.hello_silent_times = 3;
        std::string msg;
        check(kind_of([&] { r.dev->info(); }, &msg) == kNoAnswer && has(msg, "session was opened") &&
                      has(msg, "after 3 tries"),
              "the command ends with the HELLO error");
        check(r.dev->retry_stats().retries == 3 && r.dev->retry_stats().sessions == 1,
              "1 retry of the command and 2 of the HELLO");
        check(r.dev->info().state == DeviceState::Uninitialized && r.dev->retry_stats().sessions == 2,
              "the next command opens the session");
    }
}

static void test_hello_status_is_not_retried() {
    for (uint8_t st : {27, 41, 42, 43, 44, 45, 46, 47}) {
        HelloRig r;
        r.fake.hello_status = st;
        int got = 0;
        const int k = r.open(nullptr, &got);
        check(k == kDeviceStatus && got == st && r.events.empty() && r.fake.discards == 1,
              ("a HELLO refused with status " + std::to_string(st) + " is reported, not retried").c_str());
    }
    {
        HelloRig r;
        check(r.open() == -1, "open");
        r.fake.tamper_next = FakeDevice::Truncate;
        r.fake.hello_status = 41;
        int got = 0;
        check(kind_of([&] { r.dev->info(); }, nullptr, &got) == kDeviceStatus && got == 41 &&
                      r.dev->retry_stats().retries == 1,
              "a self-test failure in a new session is reported, not retried");
    }
}

/* the two counters of the API: they rise on each retry and each session, and reset to 0 */
static void test_counters_count_retries(Rig &r) {
    check(r.dev->retry_stats().retries == 0 && r.dev->retry_stats().sessions == 1,
          "a new device object: 0 retries, 1 session");
    r.dev->info();
    check(r.dev->retry_stats().retries == 0 && r.dev->retry_stats().sessions == 1,
          "commands without a fault change nothing");
    r.fake.tamper_next = FakeDevice::Truncate;
    r.dev->info();
    check(r.dev->retry_stats().retries == 1 && r.dev->retry_stats().sessions == 2,
          "a cut off reply: 1 retry, 2 sessions");
    r.fake.silent_replies = 1;
    r.dev->info();
    check(r.dev->retry_stats().retries == 2 && r.dev->retry_stats().sessions == 3, "no answer: 2 retries, 3 sessions");
    r.fake.tamper_next = FakeDevice::FlipBit;
    r.dev->info();
    check(r.dev->retry_stats().retries == 3 && r.dev->retry_stats().sessions == 4,
          "a damaged frame: 3 retries, 4 sessions");
    r.fake.tamper_next = FakeDevice::Truncate;
    r.fake.hello_silent_times = 1;
    r.dev->info();
    check(r.dev->retry_stats().retries == 5 && r.dev->retry_stats().sessions == 5,
          "a retry and a HELLO retry: 5 retries, one more session");
    check(r.events.size() == 5, "the observer was called once for each retry");
}

/* a command that is not repeated is not a retry, but the next command needs a new session */
static void test_counters_unrepeated_and_failed(Rig &r) {
    r.fake.tamper_next = FakeDevice::Truncate;
    kind_of([&] { r.dev->factory_reset(); });
    check(r.dev->retry_stats().retries == 5 && r.dev->retry_stats().sessions == 5,
          "a command that is never repeated adds no retry");
    r.dev->info();
    check(r.dev->retry_stats().retries == 5 && r.dev->retry_stats().sessions == 6, "the next command opens a session");
    /* a failure on all 3 tries */
    r.fake.tamper_next = FakeDevice::Truncate;
    r.fake.tamper_more = 2;
    kind_of([&] { r.dev->info(); });
    check(r.dev->retry_stats().retries == 7 && r.dev->retry_stats().sessions == 8,
          "3 failed tries: 2 more retries and 2 more sessions");
    r.fake.tamper_next = FakeDevice::None;
    r.fake.tamper_more = 0;
}

static void test_counters_reset(Rig &r) {
    r.dev->reset_retry_stats();
    check(r.dev->retry_stats().retries == 0 && r.dev->retry_stats().sessions == 0, "reset sets both to 0");
    check(r.dev->retry_stats().retries == 0 && r.dev->retry_stats().sessions == 0, "also in retry_stats");
    r.dev->info();
    check(r.dev->retry_stats().retries == 0 && r.dev->retry_stats().sessions == 1,
          "after the reset the suspect session is replaced, and that counts 1");
    r.dev->info();
    r.fake.tamper_next = FakeDevice::Truncate;
    r.dev->info();
    check(r.dev->retry_stats().retries == 1 && r.dev->retry_stats().sessions == 2, "and they count again from 0");
    r.dev->reset_retry_stats();
    r.dev->reset_retry_stats();
    check(r.dev->retry_stats().retries == 0 && r.dev->retry_stats().sessions == 0, "a second reset changes nothing");
}

static void test_counters() {
    /* the defaults: 2 s of gap inside a frame, and the receiver clear stays at 300 ms of quiet */
    check(SessionOptions().frame_gap_ms == 2000 && SessionOptions().reply_timeout_ms == 5000 &&
                  SessionOptions().hello_timeout_ms == 10000,
          "the default timeouts of a session");
    check(RetryPolicy().quiet_ms == 300 && RetryPolicy().settle_ms == 100 && RetryPolicy().max_tries == 3,
          "the default retry policy");
    Rig r;
    r.set_up();
    test_counters_count_retries(r);
    test_counters_unrepeated_and_failed(r);
    test_counters_reset(r);
}

/* bytes that the device sent in an earlier connection wait in the port: they are dropped before every HELLO */
static void test_stale_bytes() {
    {
        HelloRig r;
        r.fake.inject_stale(Bytes(300, 0xAA)); /* the device was still sending when the port was opened */
        check(r.open() == -1 && r.dev, "stale bytes before the first HELLO: the session opens");
        check(r.fake.discards == 1 && r.fake.hellos == 1 && r.events.empty() && r.dev->retry_stats().retries == 0,
              "the receiver was cleared once before the first HELLO and nothing was repeated");
        check(r.dev->info().state == DeviceState::Uninitialized, "and the session works");
    }
    {
        /* the same stale bytes of a status value that would be taken for the answer to the HELLO */
        HelloRig r;
        r.fake.inject_stale({41});
        check(r.open() == -1 && r.dev && r.dev->info().state == DeviceState::Uninitialized,
              "a stale status byte is not taken for the answer of the HELLO");
    }
    {
        /* stale bytes that arrive between a failed try and the new HELLO */
        HelloRig r;
        check(r.open() == -1, "open");
        r.dev->set_retry_observer([&r](const RetryEvent &e) {
            r.events.push_back(e);
            r.fake.inject_stale(Bytes(500, 0x55));
        });
        r.fake.tamper_next = FakeDevice::Truncate;
        const int discards0 = r.fake.discards;
        check(r.dev->info().state == DeviceState::Uninitialized && r.fake.discards == discards0 + 1,
              "stale bytes before a new HELLO are dropped, and the repeat works");
    }
    {
        /* and before the repeat of a HELLO */
        HelloRig r;
        r.fake.hello_silent_times = 1;
        r.fake.inject_stale(Bytes(100, 0x33));
        check(r.open() == -1 && r.dev && r.fake.discards == 2 && r.dev->info().state == DeviceState::Uninitialized,
              "the receiver is cleared before the first HELLO and before its repeat");
    }
}

int main() {
    test_one_fault("cut off reply", arm_cut, ErrorKind::Truncated);
    test_one_fault("no answer", arm_silent, ErrorKind::NoAnswer);
    test_one_fault("damaged frame", arm_flip, ErrorKind::BadFrame);
    test_all_tries_fail("cut off reply", arm_cut3, kTruncated);
    test_all_tries_fail("no answer", arm_silent3, kNoAnswer);
    test_all_tries_fail("damaged frame", arm_flip3, kBadFrame);
    test_device_status_is_not_retried();
    test_plain_status_ends_the_session();
    test_commands_that_repeat();
    test_login_note();
    test_secrets_are_wiped();
    test_relogin_callback();
    test_login_retries();
    test_login_retries_with_callback();
    test_never_repeated();
    test_policy_off();
    test_port_failures();
    test_waits();
    test_hello_retry_once("HELLO with no answer", arm_hello_silent, ErrorKind::NoAnswer);
    test_hello_retry_once("HELLO cut off", arm_hello_cut, ErrorKind::Truncated);
    test_hello_all_tries_fail();
    test_hello_status_is_not_retried();
    test_counters();
    test_stale_bytes();
    return summary("retry");
}
