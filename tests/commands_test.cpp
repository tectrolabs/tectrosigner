/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include <openssl/core_names.h>
#include <openssl/evp.h>

#include <atomic>
#include <cstdio>
#include <functional>
#include <memory>
#include <string>
#include <thread>

#include "fake_device.h"
#include "keys.h"
#include "mldsa_vector.h"
#include "support.h"
#include "tectrosigner/device.h"
#include "tectrosigner/status.h"
#include "tectrosigner/verify.h"

using namespace tectrosigner;
using tectrosigner_test::FakeDevice;
using namespace tstest;

/* the status byte of a DeviceStatus error, -1 if f threw nothing, -2 for another exception, -3 for another Error */
template <typename F>
static int status_of(F f) {
    try {
        f();
    } catch (const Error &e) {
        return e.kind() == ErrorKind::DeviceStatus ? e.status() : -3;
    } catch (...) {
        return -2;
    }
    return -1;
}

template <typename F>
static bool invalid(F f) {
    try {
        f();
    } catch (const std::invalid_argument &) {
        return true;
    } catch (...) {
    }
    return false;
}

static ByteView bv(const std::string &s) {
    return ByteView(reinterpret_cast<const uint8_t *>(s.data()), s.size());
}

struct Rig {
    Key key;
    PublicKeyFile pub;
    FakeDevice fake;
    std::unique_ptr<Device> dev;

    Rig() : key(new_kem_key()), pub(public_key_file(key.get())), fake(key.get(), pub), dev(Device::open(fake, pub)) {}
};

static const std::string kUser = "user-pin-1234", kAdmin = "admin-pin-5678", kReset = "reset-code-9012";

static void set_up(Rig &r) {
    r.dev->initialize(bv(kUser), bv(kAdmin), bv(kReset));
}

static void test_init_and_login() {
    Rig r;
    check(r.dev->login(Role::User, bv(kUser)).status == 34, "login on an Uninitialized device gives 34");
    /* a command that needs a role is refused with status 36, also when the device is not set up */
    check(r.dev->info().state == DeviceState::Uninitialized && status_of([&] { r.dev->generate_key(0, "x", 0); }) == 36,
          "keygen without a login on an Uninitialized device gives 36");
    check(invalid([&] { r.dev->initialize(bv("short"), bv(kAdmin), bv(kReset)); }), "a 5 byte secret is refused");
    check(invalid([&] { r.dev->initialize(bv(std::string(65, 'a')), bv(kAdmin), bv(kReset)); }),
          "a 65 byte secret is refused");
    check(invalid([&] { r.dev->initialize(bv(kUser), bv(kUser), bv(kReset)); }), "equal secrets are refused");
    check(r.fake.state == 0, "nothing was sent for a refused INIT");
    set_up(r);
    check(r.dev->info().state == DeviceState::Ready, "INIT makes the device Ready");
    check(status_of([&] { set_up(r); }) == 34, "INIT on a Ready device gives 34");

    LoginResult l = r.dev->login(Role::User, bv(kUser));
    check(l.ok() && l.tries_left == 10, "a right user PIN, 10 tries left");
    l = r.dev->login(Role::Admin, bv("wrong-admin-pin"));
    check(l.status == 31 && l.tries_left == 9, "a wrong admin PIN, 9 tries left");
    l = r.dev->login(Role::Admin, bv("wrong-admin-pin"));
    check(l.status == 31 && l.tries_left == 8, "again, 8 tries left");
    l = r.dev->login(Role::Admin, bv(kAdmin));
    check(l.ok() && l.tries_left == 10, "the right admin PIN resets the counter");
    check(invalid([&] { r.dev->login(Role::Reset, bv("short")); }),
          "a login with a short secret is refused before sending");
}

static void test_blocking_and_unblock() {
    Rig r;
    set_up(r);
    LoginResult l;
    for (int i = 0; i < 10; i++) {
        l = r.dev->login(Role::User, bv("wrong-user-pin"));
    }
    check(l.status == 31 && l.tries_left == 0, "the 10th wrong try leaves 0 tries");
    l = r.dev->login(Role::User, bv(kUser));
    check(l.status == 32 && l.tries_left == 0, "then the user PIN is blocked, even the right one");

    check(status_of([&] { r.dev->unblock_user_pin(bv("new-user-pin-1")); }) == 36,
          "unblock without the admin role gives 36");
    check(r.dev->login(Role::Admin, bv(kAdmin)).ok(), "admin login");
    r.dev->unblock_user_pin(bv("new-user-pin-1"));
    check(r.dev->login(Role::User, bv(kUser)).status == 31, "the old user PIN is gone");
    check(r.dev->login(Role::User, bv("new-user-pin-1")).ok(), "the new user PIN works");
    check(invalid([&] { r.dev->unblock_user_pin(bv("short")); }), "a short new PIN is refused");

    /* the admin PIN is blocked and the reset code resets its counter */
    for (int i = 0; i < 10; i++) {
        r.dev->login(Role::Admin, bv("wrong-admin-pin"));
    }
    check(r.dev->login(Role::Admin, bv(kAdmin)).status == 32, "the admin PIN is blocked");
    check(status_of([&] { r.dev->unblock_admin_pin(); }) == 36, "unblock admin without the reset role gives 36");
    check(r.dev->login(Role::Reset, bv(kReset)).ok(), "reset login");
    r.dev->unblock_admin_pin();
    check(r.dev->login(Role::Admin, bv(kAdmin)).ok(), "the admin PIN works again");
}

static void test_change_pin() {
    Rig r;
    set_up(r);
    check(invalid([&] { r.dev->change_pin(bv(kUser), bv(kUser)); }), "the same PIN is refused before sending");
    LoginResult l = r.dev->change_pin(bv("wrong-user-pin"), bv("brand-new-pin-1"));
    check(l.status == 31 && l.tries_left == 9, "a wrong current PIN is counted");
    l = r.dev->change_pin(bv(kUser), bv("brand-new-pin-1"));
    check(l.ok() && l.tries_left == 10, "the PIN changes");
    check(r.dev->login(Role::User, bv(kUser)).status == 31, "the old PIN fails");
    check(r.dev->login(Role::User, bv("brand-new-pin-1")).ok(), "the new PIN works");
}

static void test_slots() {
    Rig r;
    set_up(r);
    check(status_of([&] { r.dev->list_slots(); }) == 36, "list without a role gives 36");
    check(status_of([&] { r.dev->generate_key(3, "k", 0); }) == 36, "keygen without the admin role gives 36");
    check(r.dev->login(Role::User, bv(kUser)).ok(), "user login");
    check(status_of([&] { r.dev->generate_key(3, "k", 0); }) == 36, "keygen with the user role gives 36");
    check(r.dev->list_slots().size() == 32, "the user lists 32 slots");
    check(r.dev->login(Role::Admin, bv(kAdmin)).ok(), "admin login");

    Bytes pk = r.dev->generate_key(3, "release key", 1700000000ULL);
    check(pk.size() == 2592, "keygen returns 2592 bytes");
    check(status_of([&] { r.dev->generate_key(3, "again", 0); }) == 39, "keygen into an active slot gives 39");
    check(r.dev->public_key(3) == pk, "pubkey returns the same key");
    check(status_of([&] { r.dev->public_key(4); }) == 38, "pubkey of an empty slot gives 38");

    std::vector<SlotInfo> l = r.dev->list_slots();
    check(l[3].state == SlotState::Active && l[3].locked && l[3].algorithm == SlotAlgorithm::MlDsa87 &&
                  l[3].label == "release key" && l[3].created_unix_seconds == 1700000000ULL,
          "list shows the key, locked, with label and time");
    check(l[2].state == SlotState::Empty && l[4].state == SlotState::Empty, "other slots are empty");

    r.dev->set_slot_label(3, "new label");
    check(r.dev->list_slots()[3].label == "new label", "set_label changes the label");
    check(status_of([&] { r.dev->set_slot_label(4, "x"); }) == 38, "set_label of an empty slot gives 38");
    check(invalid([&] { r.dev->generate_key(3, std::string(33, 'a'), 0); }), "a 33 byte label is refused");
    check(invalid([&] { r.dev->generate_key(32, "a", 0); }), "slot 32 is refused");
    check(invalid([&] { r.dev->public_key(-1); }), "slot -1 is refused");
    check(r.dev->generate_key(5, std::string(32, 'z'), 0).size() == 2592 &&
                  r.dev->list_slots()[5].label == std::string(32, 'z'),
          "a 32 byte label is fine");
    check(status_of([&] { r.dev->generate_key(6, std::string("ab\0cd", 5), 0); }) == 33,
          "bytes after a zero in a label give 33");

    check(status_of([&] { r.dev->delete_slot(3); }) == 37 && r.dev->list_slots()[3].state == SlotState::Active,
          "delete of a locked slot gives 37");
    check(r.dev->unlock_slot(3) == 60, "unlock gives a window of 60 s");
    check(status_of([&] { r.dev->unlock_slot(4); }) == 38, "unlock of an empty slot gives 38");
    r.dev->delete_slot(3);
    check(r.dev->list_slots()[3].state == SlotState::Empty, "delete after unlock empties the slot");
    r.dev->delete_slot(9);
    check(true, "delete of an empty slot works with the admin role alone");

    r.fake.expire_timed_roles();
    check(status_of([&] { r.dev->generate_key(7, "k", 0); }) == 36, "an expired admin role gives 36");
    check(r.dev->list_slots().size() == 32, "the user role does not expire");
    r.dev->logout();
    check(status_of([&] { r.dev->list_slots(); }) == 36, "logout clears the roles");
}

static void test_sign_and_verify(Rig &r, const Bytes &pk, const Bytes &msg) {
    SignResult s = r.dev->sign(31, msg);
    check(s.signature.size() == 4627 && s.public_key == pk, "sign returns the signature and the key of the slot");
    check(verify(pk, msg, s.signature), "the signature verifies");
    Bytes other = msg;
    other[0] ^= 1;
    check(!verify(pk, other, s.signature), "it does not verify for another message");
    SignResult s2 = r.dev->sign(31, msg);
    check(s2.signature != s.signature && verify(pk, msg, s2.signature),
          "a second signature differs (hedged) and verifies");

    check(verify(pk, ByteView(), r.dev->sign(31, ByteView()).signature), "an empty message");
    Bytes big(1 << 20);
    for (size_t i = 0; i < big.size(); i++) {
        big[i] = static_cast<uint8_t>(i * 131 + 7);
    }
    check(verify(pk, big, r.dev->sign(31, big).signature), "a message of 1 MiB");
}

static void test_sign_mu_and_slots(Rig &r, const Bytes &pk, const Bytes &msg) {
    /* compute_mu is the mu of OpenSSL: a signature over mu verifies as a signature over the message */
    const auto mu = compute_mu(pk, msg);
    check(verify(pk, msg, r.dev->sign_mu(31, mu)), "sign_mu over compute_mu verifies for the message");
    check(invalid([&] { r.dev->sign_mu(31, Bytes(63)); }), "mu of 63 bytes is refused");
    check(status_of([&] { r.dev->sign(30, msg); }) == 38, "sign in an empty slot gives 38");
}

static void test_sign_context(Rig &r, const Bytes &pk, const Bytes &msg) {
    /* a context string (the device signs the mu that the host made with it) */
    const Bytes context = {'c', 'o', 'n', 't', 'e', 'x', 't'};
    SignResult sc = r.dev->sign(31, msg, context);
    check(sc.public_key == pk && verify(pk, msg, sc.signature, context), "a signature with a context verifies with it");
    check(!verify(pk, msg, sc.signature), "...and not without it");
    check(!verify(pk, msg, sc.signature, Bytes{'o', 't', 'h', 'e', 'r'}), "...and not with another one");
    check(!verify(pk, msg, r.dev->sign(31, msg).signature, context),
          "a signature without a context does not verify with one");
    const int frames_before = r.fake.frames_opened;
    check(invalid([&] { r.dev->sign(31, msg, Bytes(256)); }), "a context of 256 bytes is refused");
    check(r.fake.frames_opened == frames_before, "...before anything is sent to the device");
    check(verify(pk, msg, r.dev->sign(31, msg, Bytes(255, 'x')).signature, Bytes(255, 'x')),
          "a context of 255 bytes works");
}

static void test_sign_bad_signature(Rig &r, const Bytes &msg) {
    const Bytes context = {'c', 'o', 'n', 't', 'e', 'x', 't'};
    r.fake.corrupt_signature = true;
    bool caught_special = false;
    try {
        r.dev->sign(31, msg, context);
    } catch (const BadSignatureError &) {
        caught_special = true;
    } catch (...) {
    }
    check(caught_special, "a signature that does not verify is a BadSignatureError (also with a context)");
    bool caught = false;
    try {
        r.dev->sign(31, msg);
    } catch (const Error &e) {
        caught = e.kind() == ErrorKind::BadSignature &&
                 std::string(e.what()).find("does NOT verify") != std::string::npos;
    }
    check(caught, "a signature that does not verify is never returned");
    r.fake.corrupt_signature = false;
}

static void test_verify_known_answer() {
    /* the fixed ML-DSA-87 known answer through the public function */
    using namespace tectrosigner_test;
    Bytes kpk(kv_mldsa_pk, kv_mldsa_pk + sizeof kv_mldsa_pk), kmsg(kv_mldsa_msg, kv_mldsa_msg + sizeof kv_mldsa_msg),
            ksig(kv_mldsa_sig, kv_mldsa_sig + sizeof kv_mldsa_sig);
    check(verify(kpk, kmsg, ksig), "verify accepts the known answer");
    ksig[7] ^= 1;
    check(!verify(kpk, kmsg, ksig), "verify refuses it with one bit changed");
    check(invalid([&] { compute_mu(Bytes(10), kmsg); }), "compute_mu refuses a short key");
}

static void test_sign() {
    Rig r;
    set_up(r);
    r.dev->login(Role::Admin, bv(kAdmin));
    Bytes pk = r.dev->generate_key(31, "ts-test", 0);
    check(status_of([&] { r.dev->sign(31, bv("hello")); }) == 36,
          "sign without the user role gives 36 (the admin cannot sign)");
    check(r.dev->login(Role::User, bv(kUser)).ok(), "user login");

    Bytes msg = {'f', 'i', 'r', 'm', 'w', 'a', 'r', 'e'};
    test_sign_and_verify(r, pk, msg);
    test_sign_mu_and_slots(r, pk, msg);
    test_sign_context(r, pk, msg);
    test_sign_bad_signature(r, msg);
    test_verify_known_answer();
}

static void test_reset_and_health() {
    Rig r;
    set_up(r);
    r.dev->login(Role::Admin, bv(kAdmin));
    r.dev->generate_key(1, "a", 0);
    check(status_of([&] { r.dev->factory_reset(); }) == 36, "factory reset without the reset role gives 36");
    check(r.fake.state == 1 && r.fake.slots[1].state == 1, "nothing was erased");
    check(r.dev->login(Role::Reset, bv(kReset)).ok(), "reset login");
    r.dev->factory_reset();
    check(r.dev->info().state == DeviceState::Uninitialized && r.fake.slots[1].state == 0 && r.fake.secret[0].empty(),
          "factory reset erases keys and secrets");
    check(status_of([&] { r.dev->factory_reset(); }) == 34, "a second reset gives 34 (nothing to erase)");
    set_up(r);
    check(r.dev->info().state == DeviceState::Ready, "the device can be set up again");

    check(r.dev->health_status() == 0, "health is 0");
    r.fake.health_status = 5;
    check(r.dev->health_status() == 5, "health returns the failed status and does not throw");
    check(status_of([&] { r.dev->random_block(RandomSource::Noise1); }) == 5,
          "a random block with a failed test throws status 5");
    r.fake.health_status = 0;
}

/* The texts of a reply with a wrong size name the command as a user types it. */
static void test_odd_reply_sizes() {
    Rig r;
    set_up(r);

    struct Case {
        unsigned cmd;
        const char *text;
        std::function<void()> call;
    } cases[] = {
            {1, "info: the reply has an unexpected size", [&] { r.dev->info(); }},
            {300, "health: the reply has an unexpected size", [&] { r.dev->health_status(); }},
            {7, "keygen: the reply has an unexpected size", [&] { r.dev->generate_key(1, "a", 0); }},
            {8, "list: the reply has an unexpected size", [&] { r.dev->list_slots(); }},
            {9, "pubkey: the reply has an unexpected size", [&] { r.dev->public_key(1); }},
            {11, "unlock: the reply has an unexpected size", [&] { r.dev->unlock_slot(1); }},
            {13, "sign: the reply has an unexpected size", [&] { r.dev->sign_mu(1, Bytes(64, 1)); }},
    };

    for (const Case &c : cases) {
        r.fake.odd_size_reply_for = c.cmd;
        std::string what;
        try {
            c.call();
        } catch (const Error &e) {
            what = e.what();
        }
        check(what == c.text, (std::string("the text for ") + c.text).c_str());
    }
    r.fake.odd_size_reply_for = 0;
}

/* the major version of the firmware is the product, a newer model is refused */
static void test_unknown_model() {
    Rig r;
    DeviceInfo i = r.dev->info();
    check(i.product == "TectroSigner PQ" && i.firmware_major == 1 && i.firmware_minor == 5, "info names the product");
    r.fake.firmware_minor = 9;
    check(r.dev->info().firmware_minor == 9, "any minor of a known major is accepted");
    r.fake.firmware_major = 2;
    bool refused = false;
    try {
        r.dev->info();
    } catch (const Error &e) {
        refused = e.kind() == ErrorKind::UnknownModel &&
                  std::string(e.what()).find("firmware 2.9") != std::string::npos &&
                  std::string(e.what()).find("needs a newer version of tsigner") != std::string::npos;
    }
    check(refused, "a major version that is not in the table is refused");
}

static void test_random_and_threads() {
    Rig r;
    int blocks = 0;
    size_t total = 0;
    r.dev->random_stream(RandomSource::Entropy, [&](const Bytes &b) {
        blocks++;
        total += b.size();
        return blocks < 3;
    });
    check(blocks == 3 && total == 48000, "random_stream runs until the sink says stop");
    check(r.dev->random_block(RandomSource::Noise2).size() == 16000, "noise 2");

    std::atomic<int> good{0};
    std::vector<std::thread> t;
    for (int k = 0; k < 4; k++) {
        t.emplace_back([&] {
            for (int i = 0; i < 25; i++) {
                if (r.dev->info().serial == r.pub.serial()) {
                    good++;
                }
            }
        });
    }
    for (auto &x : t) {
        x.join();
    }
    check(good == 100, "four threads share one device without breaking the session");
}

int main() {
    test_init_and_login();
    test_blocking_and_unblock();
    test_change_pin();
    test_slots();
    test_sign();
    test_reset_and_health();
    test_odd_reply_sizes();
    test_unknown_model();
    test_random_and_threads();
    return summary("commands");
}
