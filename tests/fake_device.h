/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <array>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <string>

#include "crypto/crypto.h"
#include "core/frame.h"
#include "tectrosigner/public_key_file.h"
#include "tectrosigner/transport.h"

namespace tectrosigner_test {

using namespace tectrosigner;

/* The device side of the protocol, as a Transport, so the session can be tested without hardware.
 * It decapsulates the HELLO with its own ML-KEM-1024 key, derives the keys the same way the library does,
 * opens the frames of the host with the counter it expects (and says nothing to a frame it cannot open,
 * like the real device) and answers INFO, the random commands and a few test commands. */
class FakeDevice : public Transport {
public:
    /* Things the test can make go wrong. */
    bool hello_silent = false;
    int hello_silent_times = 0; /* the next HELLOs get no answer */
    int hello_cut_times = 0;    /* the next HELLO answers stop in the middle of the nonce */
    uint8_t hello_status = 0;   /* a plain status instead of the HELLO answer */

    enum Tamper { None, FlipBit, Truncate, BadLength, PlainStatus } tamper_next = None;

    int tamper_delay = 0;    /* this many answers are sent whole before the tampering starts */
    int tamper_more = 0;     /* how many answers after the next one are tampered the same way */
    int interrupt_reads = 0; /* the next reads throw InterruptedError, like a port whose interrupt check says stop */
    uint8_t firmware_major = 1, firmware_minor = 5; /* what INFO reports */
    unsigned odd_size_reply_for = 0; /* the answer to this command number has a size that no command has */
    int silent_replies = 0;          /* the next answers are dropped (the device did the work and says nothing) */
    int hellos = 0;                  /* how many HELLOs the device answered */
    int discards = 0;                /* how many times the host cleared the receiver */
    int login_commands = 0;          /* how many login commands (any role) the device received, right or wrong */

    /* bytes that the device sent in an earlier connection and that wait in the port */
    void inject_stale(const Bytes &b) { push(b); }

    /* The state of the fake device, so tests can look at it and set it up. */
    uint8_t state = 0; /* 0 Uninitialized, 1 Ready, 3 Tampered */
    uint8_t flags = 0;
    uint8_t protection = 2;
    /* Fills the 16001 bytes of a random answer (the status byte first). Arguments: the command and the block number. */
    std::function<void(uint16_t, int, Bytes &)> random_fill;
    uint8_t health_status = 0;  /* what HEALTH_STATUS and the random commands report */
    std::string secret[3];      /* user PIN, admin PIN, reset code */
    int counter[3] = {0, 0, 0}; /* failed tries, blocked at 10 */
    bool role[3] = {false, false, false};

    struct Slot {
        int state = 0; /* 0 empty, 1 active, 2 damaged */
        bool locked = true;
        bool unlocked_now = false;
        std::string label;
        uint64_t created = 0;
        Bytes pk;
        std::shared_ptr<EVP_PKEY> key;
    } slots[32];

    bool corrupt_signature = false; /* flips a bit in every signature */
    int deletes_reaching_store = 0;
    int frames_opened = 0;
    int frames_refused = 0;
    uint64_t last_counter_seen = 0;

    /* key is the ML-KEM-1024 key pair of the device and pub is the public key file the host uses. */
    FakeDevice(EVP_PKEY *key, const PublicKeyFile &pub) : key_(key), serial_(pub.serial()) {}

    size_t read(uint8_t *buf, size_t n, int) override {
        if (interrupt_reads > 0) {
            interrupt_reads--;
            throw InterruptedError("interrupted");
        }
        /* the host stopped writing in the middle of a HELLO: the device drains its input and says 22 */
        if (out_.empty() && !in_.empty() && in_[0] == kTypeHello && in_.size() >= 2 &&
            in_.size() < 2 + crypto::kMlKem1024CiphertextBytes) {
            in_.clear();
            push({22});
        }
        size_t k = 0;
        while (k < n && !out_.empty()) {
            buf[k++] = out_.front();
            out_.pop_front();
        }
        return k;
    }

    void write(ByteView d) override {
        in_.insert(in_.end(), d.data(), d.data() + d.size());
        process();
    }

    void discard_input(int) override {
        out_.clear();
        discards++;
    }

private:
    EVP_PKEY *key_;
    std::string serial_;
    Bytes in_;
    std::deque<uint8_t> out_;
    bool up_ = false;
    std::unique_ptr<FrameCodec> h2d_, d2h_;
    uint64_t c_h2d_ = 0, c_d2h_ = 0;
    int bad_in_a_row_ = 0;

    void push(const Bytes &b) { out_.insert(out_.end(), b.begin(), b.end()); }

    void do_hello(ByteView ct) {
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> c(
                EVP_PKEY_CTX_new_from_pkey(nullptr, key_, nullptr), EVP_PKEY_CTX_free);
        uint8_t secret[32];
        size_t sl = sizeof secret;
        if (!c || EVP_PKEY_decapsulate_init(c.get(), nullptr) != 1 ||
            EVP_PKEY_decapsulate(c.get(), secret, &sl, ct.data(), ct.size()) != 1) {
            push({25});
            return;
        }
        uint8_t nonce[32];
        RAND_bytes(nonce, sizeof nonce);
        Bytes okm = crypto::shake256({ByteView(secret, 32), ct, ByteView(nonce, 32), ByteView::text(serial_.c_str()),
                                      ByteView::text("TectroSign v1")},
                                     64);
        h2d_.reset(new FrameCodec(ByteView(okm.data(), 32)));
        d2h_.reset(new FrameCodec(ByteView(okm.data() + 32, 32)));
        c_h2d_ = c_d2h_ = 0;
        up_ = true;
        hellos++;
        clear_roles(); /* a role lasts as long as its session */
        bad_in_a_row_ = 0;
        Bytes reply = {0};
        reply.insert(reply.end(), nonce, nonce + 32);
        push(reply);
    }

    void answer(const Bytes &plain) {
        if (tamper_delay > 0 && (tamper_next != None || silent_replies > 0)) {
            tamper_delay--;
            push(d2h_->seal(c_d2h_++, plain));
            return;
        }
        if (silent_replies > 0) {
            silent_replies--;
            c_d2h_++;
            return;
        }
        if (tamper_next == PlainStatus) {
            if (tamper_more > 0) {
                tamper_more--;
            } else {
                tamper_next = None;
            }
            push({30});
            return;
        }
        Bytes frame = d2h_->seal(c_d2h_++, plain);
        switch (tamper_next) {
            case FlipBit:
                frame[5] ^= 1;
                break;
            case Truncate:
                frame.resize(frame.size() - 5);
                break;
            case BadLength:
                frame[1] = 0x01;
                frame[2] = 0x40;
                break; /* 16385 */
            default:
                break;
        }
        if (tamper_more > 0) {
            tamper_more--;
        } else {
            tamper_next = None;
        }
        push(frame);
    }

    static bool valid_len(size_t n) { return n >= 8 && n <= 64; }

    static std::string str(const uint8_t *p, size_t n) { return std::string(reinterpret_cast<const char *>(p), n); }

    /* a label is well formed here when nothing follows the first zero byte (the real device also checks UTF-8) */
    static bool label_ok(const uint8_t *p) {
        size_t end = 0;
        while (end < 32 && p[end] != 0) {
            end++;
        }
        for (size_t i = end; i < 32; i++) {
            if (p[i] != 0) {
                return false;
            }
        }
        for (size_t i = 0; i < end;) {
            const uint8_t c = p[i];
            size_t more;
            if (c < 0x20 || c == 0x7F) {
                return false; /* a control character */
            }
            if (c < 0x80) {
                more = 0;
            } else if (c >= 0xC2 && c <= 0xDF) {
                more = 1;
            } else if (c >= 0xE0 && c <= 0xEF) {
                more = 2;
            } else if (c >= 0xF0 && c <= 0xF4) {
                more = 3;
            } else {
                return false;
            }
            for (size_t k = 1; k <= more; k++) {
                if (i + k >= end || (p[i + k] & 0xC0) != 0x80) {
                    return false;
                }
            }
            if (c == 0xC2 && p[i + 1] < 0xA0) {
                return false; /* U+0080 to U+009F are control characters */
            }
            i += more + 1;
        }
        return true;
    }

    Bytes status_only(uint8_t st) { return Bytes{st}; }

    Bytes sign_with(EVP_PKEY *key, ByteView mu) {
        EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(nullptr, "ML-DSA-87", nullptr);
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> c(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr),
                                                                      EVP_PKEY_CTX_free);
        int flag = 1;
        OSSL_PARAM p[2] = {OSSL_PARAM_construct_int("mu", &flag), OSSL_PARAM_construct_end()};
        size_t sl = 0;
        EVP_PKEY_sign_message_init(c.get(), alg, p);
        EVP_PKEY_sign(c.get(), nullptr, &sl, mu.data(), mu.size());
        Bytes sig(sl);
        EVP_PKEY_sign(c.get(), sig.data(), &sl, mu.data(), mu.size());
        sig.resize(sl);
        EVP_SIGNATURE_free(alg);
        return sig;
    }

    /* the check of a secret: 0 accepted, 31 wrong, 32 blocked. The counter and the tries left follow the firmware. */
    uint8_t check_secret(int which, const uint8_t *p, size_t n, uint8_t &tries) {
        if (counter[which] >= 10) {
            tries = 0;
            return 32;
        }
        if (str(p, n) == secret[which]) {
            counter[which] = 0;
            tries = 10;
            return 0;
        }
        counter[which]++;
        tries = static_cast<uint8_t>(10 - counter[which]);
        return 31;
    }

    void clear_roles() {
        role[0] = role[1] = role[2] = false;
        for (Slot &s : slots) {
            s.unlocked_now = false;
        }
    }

public:
    /* the admin and the reset role end 60 s after the login, a test makes that happen with this */
    void expire_timed_roles() {
        role[1] = role[2] = false;
        for (Slot &s : slots) {
            s.unlocked_now = false;
        }
    }

private:
    Bytes handle(unsigned cmd, const uint8_t *d, size_t n) {
        if (cmd == odd_size_reply_for) {
            return Bytes{0, 1, 2, 3, 4};
        }
        const bool ready = state == 1;
        const bool storage_ok = state == 0 || state == 1;
        switch (cmd) {
            case 1: { /* INFO */
                /* the full size is reserved first, so that no step can look like a write past the end */
                Bytes r;
                r.reserve(1 + serial_.size() + 6);
                r.push_back(0);
                r.insert(r.end(), serial_.begin(), serial_.end());
                for (const uint8_t b : {firmware_major, firmware_minor, uint8_t{1}, state, protection, flags}) {
                    r.push_back(b);
                }
                return r;
            }
            case 300:
                return status_only(health_status);
            case 304:
            case 305:
            case 306:
            case 308: {
                if (health_status) {
                    return status_only(health_status);
                }
                Bytes r = {0};
                for (size_t i = 0; i < 16000; i++) {
                    r.push_back(static_cast<uint8_t>(i * 7 + cmd + random_calls_));
                }
                if (random_fill) {
                    random_fill(cmd, random_calls_, r); /* a test can put its own data after the status byte */
                }
                random_calls_++; /* every block differs from the one before */
                return r;
            }
            case 900: {
                Bytes r = {0};
                r.insert(r.end(), d, d + n);
                return r;
            }
            case 901: {
                Bytes r = {0};
                r.resize(kMaxFramePlaintext, 0x5a);
                return r;
            }
            case 2: { /* INIT: the state gate, then the format, then the state of INIT */
                if (!storage_ok) {
                    return status_only(34);
                }
                if (n < 3) {
                    return status_only(33);
                }
                const size_t l0 = d[0], l1 = d[1], l2 = d[2];
                if (!valid_len(l0) || !valid_len(l1) || !valid_len(l2) || n != 3 + l0 + l1 + l2) {
                    return status_only(33);
                }
                const std::string a = str(d + 3, l0), b = str(d + 3 + l0, l1), c = str(d + 3 + l0 + l1, l2);
                if (a == b || a == c || b == c) {
                    return status_only(33);
                }
                if (state != 0) {
                    return status_only(34);
                }
                secret[0] = a;
                secret[1] = b;
                secret[2] = c;
                counter[0] = counter[1] = counter[2] = 0;
                clear_roles();
                state = 1;
                return status_only(0);
            }
            case 3:
            case 4:
            case 5: { /* logins */
                login_commands++;
                const int which = static_cast<int>(cmd) - 3;
                if (!storage_ok) {
                    role[which] = false;
                    return Bytes{34, 0xFF};
                }
                if (!valid_len(n)) {
                    role[which] = false;
                    return Bytes{33, 0xFF};
                }
                if (!ready) {
                    role[which] = false;
                    return Bytes{34, 0xFF};
                }
                uint8_t tries = 0;
                const uint8_t st = check_secret(which, d, n, tries);
                role[which] = st == 0;
                if (st == 0) {
                    role_time_[which] = 0;
                }
                return Bytes{st, tries};
            }
            case 6: /* LOGOUT */
                if (n != 0) {
                    return status_only(24);
                }
                clear_roles();
                return status_only(0);
            case 7: { /* KEYGEN */
                if (!storage_ok) {
                    return status_only(34);
                }
                if (n != 41 || d[0] >= 32 || !label_ok(d + 1)) {
                    return status_only(33);
                }
                if (!role[1]) {
                    return status_only(36);
                }
                Slot &s = slots[d[0]];
                if (s.state == 1) {
                    return status_only(39);
                }
                if (s.state == 2) {
                    return status_only(40);
                }
                std::shared_ptr<EVP_PKEY> k(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87"), EVP_PKEY_free);
                size_t pl = 0;
                EVP_PKEY_get_octet_string_param(k.get(), OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &pl);
                s.pk.assign(pl, 0);
                EVP_PKEY_get_octet_string_param(k.get(), OSSL_PKEY_PARAM_PUB_KEY, s.pk.data(), pl, &pl);
                s.key = k;
                s.state = 1;
                s.locked = true;
                s.unlocked_now = false;
                s.label = str(d + 1, strnlen(reinterpret_cast<const char *>(d + 1), 32));
                s.created = 0;
                for (int i = 0; i < 8; i++) {
                    s.created |= static_cast<uint64_t>(d[33 + i]) << (8 * i);
                }
                Bytes r = {0};
                r.insert(r.end(), s.pk.begin(), s.pk.end());
                return r;
            }
            case 8: { /* LIST */
                if (!storage_ok) {
                    return status_only(34);
                }
                if (n != 0) {
                    return status_only(33);
                }
                if (!role[0] && !role[1]) {
                    return status_only(36);
                }
                Bytes r = {0};
                for (const Slot &s : slots) {
                    Bytes e(43, 0);
                    e[0] = static_cast<uint8_t>(s.state);
                    if (s.state == 1) {
                        e[1] = s.locked ? 1 : 0;
                        e[2] = 1;
                        std::copy(s.label.begin(), s.label.end(), e.begin() + 3);
                        for (int i = 0; i < 8; i++) {
                            e[35 + i] = static_cast<uint8_t>(s.created >> (8 * i));
                        }
                    }
                    r.insert(r.end(), e.begin(), e.end());
                }
                return r;
            }
            case 9: { /* PUBKEY */
                if (!storage_ok) {
                    return status_only(34);
                }
                if (n != 1 || d[0] >= 32) {
                    return status_only(33);
                }
                if (!role[0] && !role[1]) {
                    return status_only(36);
                }
                const Slot &s = slots[d[0]];
                if (s.state == 0) {
                    return status_only(38);
                }
                if (s.state == 2) {
                    return status_only(40);
                }
                Bytes r = {0};
                r.insert(r.end(), s.pk.begin(), s.pk.end());
                return r;
            }
            case 10: { /* SET_LABEL */
                if (!storage_ok) {
                    return status_only(34);
                }
                if (n != 33 || d[0] >= 32 || !label_ok(d + 1)) {
                    return status_only(33);
                }
                if (!role[1]) {
                    return status_only(36);
                }
                Slot &s = slots[d[0]];
                if (s.state == 0) {
                    return status_only(38);
                }
                if (s.state == 2) {
                    return status_only(40);
                }
                s.label = str(d + 1, strnlen(reinterpret_cast<const char *>(d + 1), 32));
                return status_only(0);
            }
            case 11: { /* UNLOCK_SLOT */
                if (!storage_ok) {
                    return status_only(34);
                }
                if (n != 1 || d[0] >= 32) {
                    return status_only(33);
                }
                if (!role[1]) {
                    return status_only(36);
                }
                Slot &s = slots[d[0]];
                if (s.state == 0) {
                    return status_only(38);
                }
                if (s.state == 2) {
                    return status_only(40);
                }
                for (Slot &o : slots) {
                    o.unlocked_now = false; /* a second unlock replaces the first */
                }
                s.unlocked_now = true;
                return Bytes{0, 60};
            }
            case 12: { /* DELETE_SLOT */
                if (!storage_ok) {
                    return status_only(34);
                }
                if (n != 1 || d[0] >= 32) {
                    return status_only(33);
                }
                if (!role[1]) {
                    return status_only(36);
                }
                Slot &s = slots[d[0]];
                if (s.state == 1 && !s.unlocked_now) {
                    return status_only(37);
                }
                deletes_reaching_store++;
                for (Slot &o : slots) {
                    o.unlocked_now = false;
                }
                s = Slot();
                return status_only(0);
            }
            case 13: { /* SIGN_MU */
                if (!storage_ok) {
                    return status_only(34);
                }
                if (n != 65 || d[0] >= 32) {
                    return status_only(33);
                }
                if (!role[0]) {
                    return status_only(36);
                }
                const Slot &s = slots[d[0]];
                if (s.state == 0) {
                    return status_only(38);
                }
                if (s.state == 2) {
                    return status_only(40);
                }
                if (health_status) {
                    return status_only(health_status);
                }
                Bytes r = {0};
                Bytes sig = sign_with(s.key.get(), ByteView(d + 1, 64));
                if (corrupt_signature) {
                    sig[100] ^= 1;
                }
                r.insert(r.end(), sig.begin(), sig.end());
                return r;
            }
            case 14: { /* CHANGE_PIN */
                if (!storage_ok) {
                    return Bytes{34, 0xFF};
                }
                if (n < 2 || !valid_len(d[0]) || !valid_len(d[1]) || n != 2u + d[0] + d[1]) {
                    return Bytes{33, 0xFF};
                }
                if (str(d + 2, d[0]) == str(d + 2 + d[0], d[1])) {
                    return Bytes{33, 0xFF};
                }
                if (!ready) {
                    return Bytes{34, 0xFF};
                }
                uint8_t tries = 0;
                const uint8_t st = check_secret(0, d + 2, d[0], tries);
                if (st != 0) {
                    return Bytes{st, tries};
                }
                secret[0] = str(d + 2 + d[0], d[1]);
                return Bytes{0, tries};
            }
            case 15: { /* UNBLOCK_PIN */
                if (!storage_ok) {
                    return status_only(34);
                }
                if (n == 0) {
                    return status_only(33);
                }
                if (d[0] == 0) {
                    if (!valid_len(n - 1)) {
                        return status_only(33);
                    }
                    if (!role[1]) {
                        return status_only(36);
                    }
                    secret[0] = str(d + 1, n - 1);
                    counter[0] = 0;
                    return status_only(0);
                }
                if (d[0] == 1 && n == 1) {
                    if (!role[2]) {
                        return status_only(36);
                    }
                    counter[1] = 0;
                    return status_only(0);
                }
                return status_only(33);
            }
            case 16: { /* FACTORY_RESET */
                if (!storage_ok && state != 3) {
                    return status_only(34);
                }
                if (n != 4 || str(d, 4) != "WIPE") {
                    return status_only(33);
                }
                if (state == 0) {
                    return status_only(34);
                }
                const bool all_blocked = counter[0] >= 10 && counter[1] >= 10 && counter[2] >= 10;
                const bool ok = role[2] || all_blocked || state == 3;
                clear_roles();
                if (!ok) {
                    return status_only(36);
                }
                for (Slot &s : slots) {
                    s = Slot();
                }
                for (auto &x : secret) {
                    x.clear();
                }
                counter[0] = counter[1] = counter[2] = 0;
                state = 0;
                return status_only(0);
            }
            default:
                return status_only(29);
        }
    }

    uint64_t role_time_[3] = {0, 0, 0};
    unsigned random_calls_ = 0;

    void command(const Bytes &plain) {
        const unsigned cmd = plain[0] | (plain[1] << 8);
        const size_t dlen = plain[2] | (plain[3] << 8);
        if (plain.size() != 4 + dlen) {
            answer({24});
            return;
        }
        answer(handle(cmd, plain.data() + 4, dlen));
    }

    void process() {
        for (;;) {
            if (up_ && !in_.empty() && in_[0] == kTypeHello) {
                if (in_.size() >= 2 &&
                    in_[1] != kProtocolVersion) { /* a HELLO of another version is refused and the session goes on */
                    push({27});
                    in_.clear();
                    return;
                }
                if (in_.size() < 2 + crypto::kMlKem1024CiphertextBytes) {
                    return; /* wait for the rest */
                }
                up_ = false; /* a whole new HELLO ends the old session */
            }
            if (!up_) {
                if (in_.empty()) {
                    return;
                }
                if (in_[0] == kTypeFrame) { /* no session */
                    push({28});
                    in_.clear();
                    return;
                }
                if (in_[0] != kTypeHello) {
                    push({23});
                    in_.clear();
                    return;
                }
                if (in_.size() < 2) {
                    return;
                }
                if (in_[1] != kProtocolVersion) {
                    push({27});
                    in_.clear();
                    return;
                }
                const size_t total = 2 + crypto::kMlKem1024CiphertextBytes;
                if (in_.size() < total) {
                    return;
                }
                Bytes ct(in_.begin() + 2, in_.begin() + total);
                in_.erase(in_.begin(), in_.begin() + total);
                if (hello_silent) {
                    return;
                }
                if (hello_silent_times > 0) {
                    hello_silent_times--;
                    return;
                }
                if (hello_cut_times > 0) {
                    hello_cut_times--;
                    push({0});
                    push(Bytes(10, 0x55));
                    return;
                }
                if (hello_status) {
                    push({hello_status});
                    return;
                }
                do_hello(ct);
            } else {
                if (in_.empty()) {
                    return;
                }
                if (in_[0] != kTypeFrame) { /* an unknown message type */
                    push({23});
                    in_.clear();
                    return;
                }
                if (in_.size() < kFrameHeaderBytes) {
                    return;
                }
                const size_t len = in_[1] | (in_[2] << 8);
                if (len > 1024 || len < 4) { /* longer than a command can be, or shorter than a command header */
                    push({22});
                    in_.clear();
                    return;
                }
                const size_t total = kFrameHeaderBytes + len + kFrameTagBytes;
                if (in_.size() < total) {
                    return;
                }
                Bytes frame(in_.begin(), in_.begin() + total);
                in_.erase(in_.begin(), in_.begin() + total);
                Bytes plain;
                if (!h2d_->open(c_h2d_, frame, plain)) {
                    frames_refused++;
                    if (++bad_in_a_row_ >= 3) {
                        up_ = false; /* three bad frames in a row end the session */
                    }
                    continue; /* silence */
                }
                bad_in_a_row_ = 0;
                frames_opened++;
                last_counter_seen = c_h2d_;
                c_h2d_++;
                if (plain.size() < 4) {
                    answer({24});
                    continue;
                }
                command(plain);
            }
        }
    }
};

}  // namespace tectrosigner_test
