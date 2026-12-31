/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* A manual test of the customer commands against a real device. It is not part of ctest.
 *
 *   live_commands <device.pub> login-free
 *   live_commands <device.pub> slot-test <secrets-file> <work-dir>
 *   live_commands <device.pub> cleanup <secrets-file> <work-dir>
 *   live_commands verify <public-key-file> <message-file> <signature-file>
 *
 * The secrets file has three lines: the user PIN, the admin PIN and the reset code. Its content is only handed to the
 * library and is never printed. The test touches slot 31 only, stops at the first unexpected status and never sends
 * init, change_pin, unblock_pin or factory_reset. It sends only the right secret of each role. */
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <set>
#include <string>
#include <thread>

#include "crypto/crypto.h"
#include "tectrosigner/device.h"
#include "tectrosigner/discovery.h"
#include "tectrosigner/serial_port.h"
#include "tectrosigner/status.h"
#include "tectrosigner/verify.h"

using namespace tectrosigner;

namespace {

constexpr int kSlot = 31;

struct Stop {
    std::string why;
};

[[noreturn]] void stop(const std::string &why) {
    throw Stop{why};
}

std::string hex(const uint8_t *p, size_t n) {
    static const char *d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) {
        s += d[p[i] >> 4];
        s += d[p[i] & 15];
    }
    return s;
}

Bytes read_file(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        stop("cannot read " + path);
    }
    return Bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

void write_file(const std::string &path, const Bytes &b) {
    std::ofstream f(path, std::ios::binary);
    f.write(reinterpret_cast<const char *>(b.data()), static_cast<std::streamsize>(b.size()));
    if (!f) {
        stop("cannot write " + path);
    }
}

/* The three secrets, only handed to the library. Messages never contain a secret or its length. */
struct Secrets {
    Secret s[3];

    explicit Secrets(const std::string &path) {
        Bytes all = read_file(path);
        size_t line = 0, start = 0;
        for (size_t i = 0; i <= all.size() && line < 3; i++) {
            if (i == all.size() || all[i] == '\n') {
                size_t end = i;
                if (end > start && all[end - 1] == '\r') {
                    end--;
                }
                if (end - start < kSecretMinBytes || end - start > kSecretMaxBytes) {
                    stop("line " + std::to_string(line + 1) + " of the secrets file is not 8 to 64 bytes");
                }
                s[line] = Secret(ByteView(all.data() + start, end - start));
                line++;
                start = i + 1;
            }
        }
        crypto::cleanse(all);
        if (line < 3) {
            stop("the secrets file needs three lines");
        }
    }

    const Secret &of(Role r) const { return s[static_cast<int>(r)]; }
};

const char *role_name(Role r) {
    return r == Role::User ? "user" : r == Role::Admin ? "admin" : "reset";
}

struct Conn {
    PublicKeyFile key;
    std::unique_ptr<SerialPort> port;
    std::unique_ptr<Device> dev;

    explicit Conn(const std::string &pubfile) : key(PublicKeyFile::load(pubfile)) {
        FindResult f = find_port(key.serial());
        if (f.kind != FindResult::Found) {
            stop(f.message);
        }
        port = SerialPort::open(f.port);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        port->discard_input(50);
        dev = Device::open(*port, key);
        std::printf("session open on %s, serial %s\n", f.port.c_str(), key.serial().c_str());
    }
};

/* a login with the right secret. Anything but status 0 stops the test at once (one try may have been used). */
uint8_t login(Conn &c, const Secrets &sec, Role r) {
    LoginResult l = c.dev->login(r, sec.of(r));
    if (!l.ok()) {
        stop(std::string("login ") + role_name(r) + " gave status " + std::to_string(l.status) + " (" +
             status_text(l.status) + "), tries left " + std::to_string(l.tries_left));
    }
    std::printf("login %-5s accepted, tries left %u\n", role_name(r), l.tries_left);
    return l.tries_left;
}

void expect(bool ok, const std::string &what) {
    if (!ok) {
        stop("unexpected: " + what);
    }
    std::printf("ok   %s\n", what.c_str());
}

double mean_of(const Bytes &b) {
    unsigned long sum = 0;
    for (uint8_t x : b) {
        sum += x;
    }
    return static_cast<double>(sum) / static_cast<double>(b.size());
}

void login_free(const std::string &pubfile) {
    Conn c(pubfile);
    DeviceInfo i = c.dev->info();
    std::printf("INFO: serial %s, firmware %u.%u, protocol %u, state %u, protection %u, flags 0x%02x\n",
                i.serial.c_str(), i.firmware_major, i.firmware_minor, i.protocol_version,
                static_cast<unsigned>(i.state), static_cast<unsigned>(i.protection), i.flags);
    uint8_t h = c.dev->health_status();
    std::printf("HEALTH_STATUS: %u (%s)\n", h, status_text(h));
    if (h != 0) {
        stop("the health status is not 0");
    }

    struct {
        RandomSource s;
        const char *name;
    } src[] = {{RandomSource::Entropy, "entropy"},
               {RandomSource::Noise, "noise"},
               {RandomSource::Noise1, "noise1"},
               {RandomSource::Noise2, "noise2"}};

    for (auto &x : src) {
        Bytes b = c.dev->random_block(x.s);
        std::set<int> distinct(b.begin(), b.end());
        std::printf("%-8s %zu bytes, %zu distinct values, mean %.2f, first 8: %s\n", x.name, b.size(), distinct.size(),
                    mean_of(b), hex(b.data(), 8).c_str());
        if (b.size() != kRandomBlockBytes) {
            stop("a block is not 16000 bytes");
        }
    }
    std::printf("login-free commands done\n");
}

/* Shows the slots in use, and stops when slot 31 is not empty. */
static void check_slot_is_empty(Conn &c) {
    std::vector<SlotInfo> l = c.dev->list_slots();
    int active = 0;
    for (const SlotInfo &s : l) {
        if (s.state != SlotState::Empty) {
            active++;
            std::printf("slot %2d: state %u%s label \"%s\"\n", s.slot, static_cast<unsigned>(s.state),
                        s.locked ? " locked" : "", s.label.c_str());
        }
    }
    std::printf("%d slot(s) in use before the test\n", active);
    if (l[kSlot].state != SlotState::Empty) {
        stop("slot 31 is not empty, it is not touched");
    }
}

/* Makes the key in slot 31 and checks what the library says about it. Returns the public key. */
static Bytes make_test_key(Conn &c, Secrets &sec, const std::string &dir) {
    login(c, sec, Role::Admin);
    const uint64_t now = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
                    .count());
    auto t0 = std::chrono::steady_clock::now();
    Bytes pk = c.dev->generate_key(kSlot, "ts-test", now);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    write_file(dir + "/created", Bytes{'1'});
    write_file(dir + "/slot31.pub", pk);
    std::printf("ok   keygen slot %d in %lld ms, public key SHA-256 %s\n", kSlot, static_cast<long long>(ms),
                hex(crypto::sha256(pk).data(), 32).c_str());
    expect(pk.size() == 2592, "the public key has 2592 bytes");

    expect(c.dev->public_key(kSlot) == pk, "pubkey returns the same key");
    SlotInfo s = c.dev->list_slots()[kSlot];
    expect(s.state == SlotState::Active && s.locked && s.algorithm == SlotAlgorithm::MlDsa87 && s.label == "ts-test" &&
                   s.created_unix_seconds == now,
           "list shows the new key (active, locked, ML-DSA-87, label, time)");
    c.dev->set_slot_label(kSlot, "ts-test-2");
    expect(c.dev->list_slots()[kSlot].label == "ts-test-2", "set_label");
    return pk;
}

/* Signs with the key of slot 31 and checks the signatures. */
static void sign_with_test_key(Conn &c, Secrets &sec, const std::string &dir, const Bytes &pk) {
    /* signing needs the user role */
    login(c, sec, Role::User);
    Bytes msg(100000);
    for (size_t i = 0; i < msg.size(); i++) {
        msg[i] = static_cast<uint8_t>(i * 7 + 1);
    }
    write_file(dir + "/msg.bin", msg);
    auto t0 = std::chrono::steady_clock::now();
    SignResult r = c.dev->sign(kSlot, msg);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    write_file(dir + "/sig_lib.bin", r.signature);
    std::printf("ok   sign (public key, mu, SIGN_MU, verify) in %lld ms\n", static_cast<long long>(ms));
    expect(r.public_key == pk && r.signature.size() == 4627, "sign used the key of the slot, 4627 byte signature");
    expect(verify(pk, msg, r.signature), "verify accepts the signature of the board");
    Bytes bad = msg;
    bad[5] ^= 1;
    expect(!verify(pk, bad, r.signature), "verify refuses it for a message with one bit changed");
    Bytes badsig = r.signature;
    badsig[999] ^= 1;
    expect(!verify(pk, msg, badsig), "verify refuses a signature with one bit changed");

    SignResult e = c.dev->sign(kSlot, ByteView());
    expect(verify(pk, ByteView(), e.signature), "signature of the empty message verifies");
    SignResult r2 = c.dev->sign(kSlot, msg);
    expect(r2.signature != r.signature && verify(pk, msg, r2.signature),
           "a second signature of the same file differs (hedged) and verifies");

    /* the library computes mu, the device signs it, the check uses the message: the same chain as sign(), spelled out */
    const auto mu = compute_mu(pk, msg);
    Bytes sg = c.dev->sign_mu(kSlot, mu);
    expect(verify(pk, msg, sg), "sign_mu over compute_mu verifies for the message");
    std::printf(
            "slot-test done, slot 31 still holds the test key. Next: check the signature with another program, then run "
            "cleanup.\n");
}

void slot_test(const std::string &pubfile, const std::string &secfile, const std::string &dir) {
    Secrets sec(secfile);
    Conn c(pubfile);
    login(c, sec, Role::User);
    check_slot_is_empty(c);
    const Bytes pk = make_test_key(c, sec, dir);
    sign_with_test_key(c, sec, dir, pk);
}

void cleanup(const std::string &pubfile, const std::string &secfile, const std::string &dir) {
    Secrets sec(secfile);
    Conn c(pubfile);
    login(c, sec, Role::Admin);
    SlotInfo s = c.dev->list_slots()[kSlot];
    if (s.state == SlotState::Empty) {
        std::printf("slot 31 is empty, nothing to delete\n");
    } else {
        if (s.label.compare(0, 7, "ts-test") != 0) {
            stop("slot 31 holds a key that is not the test key, it is not touched");
        }
        int window = c.dev->unlock_slot(kSlot);
        std::printf("ok   unlock slot 31 (window %d s)\n", window);
        c.dev->delete_slot(kSlot);
        std::printf("ok   delete slot 31\n");
    }
    expect(c.dev->list_slots()[kSlot].state == SlotState::Empty, "slot 31 is empty again");
    (void)dir;

    /* the tries left of all three secrets, with the right secrets, which reset the counters */
    c.dev->logout();
    std::printf("ok   logout\n");
    uint8_t u = login(c, sec, Role::User);
    uint8_t a = login(c, sec, Role::Admin);
    uint8_t r = login(c, sec, Role::Reset);
    c.dev->logout();
    std::printf("final tries left: user %u, admin %u, reset %u\n", u, a, r);
}

void verify_files(const std::string &pk, const std::string &msg, const std::string &sig) {
    bool ok = verify(read_file(pk), read_file(msg), read_file(sig));
    std::printf("%s\n", ok ? "VALID: the library verifies this signature" : "NOT VALID");
    if (!ok) {
        stop("the signature does not verify");
    }
}

}  // namespace

int main(int argc, char **argv) {
    try {
        if (argc == 5 && std::string(argv[1]) == "verify") {
            verify_files(argv[2], argv[3], argv[4]);
        } else if (argc == 3 && std::string(argv[2]) == "login-free") {
            login_free(argv[1]);
        } else if (argc == 5 && std::string(argv[2]) == "slot-test") {
            slot_test(argv[1], argv[3], argv[4]);
        } else if (argc == 5 && std::string(argv[2]) == "cleanup") {
            cleanup(argv[1], argv[3], argv[4]);
        } else {
            std::fprintf(stderr, "usage: see the top of live_commands.cpp\n");
            return 2;
        }
        return 0;
    } catch (const Stop &s) {
        std::fprintf(stderr, "STOP: %s\n", s.why.c_str());
    } catch (const Error &e) {
        std::fprintf(stderr, "STOP: error kind %d, status %d: %s\n", static_cast<int>(e.kind()), e.status(), e.what());
    } catch (const std::exception &e) {
        std::fprintf(stderr, "STOP: %s\n", e.what());
    }
    return 1;
}
