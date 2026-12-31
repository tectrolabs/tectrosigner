/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/* What the tests of the PKCS#11 module share: fake devices behind fake ports, a provider that hands them out, and a rig
 * that starts the module on them. Everything goes through the function lists, like an application does. */
#pragma once

#include <openssl/core_names.h>
#include <openssl/evp.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "discovery/discovery_internals.h"
#include "config.h"
#include "fake_device.h"
#include "keys.h"
#include "pkcs11/pkcs11.h"
#include "provider.h"
#include "support.h"
#include "testing.h"

using namespace tectrosigner;
using namespace tectrosigner::pkcs11;
using tectrosigner_test::FakeDevice;
using namespace tstest;

inline void check_rv(CK_RV got, CK_RV want, const std::string &what) {
    g_checks++;
    if (got != want) {
        g_fail++;
        std::fprintf(stderr, "FAIL %s (got 0x%lx, wanted 0x%lx)\n", what.c_str(), static_cast<unsigned long>(got),
                     static_cast<unsigned long>(want));
    }
}

inline const std::string kUser = "user-pin-1234", kAdmin = "admin-pin-5678", kReset = "reset-code-9012";

/* ---- fake devices behind fake ports ---- */

struct Unit {
    explicit Unit(int n)
        : key(new_kem_key()),
          pub(public_key_file(key.get())),
          fake(key.get(), pub),
          port("/dev/fake" + std::to_string(n)) {
        fake.state = 1;
        fake.secret[0] = kUser;
        fake.secret[1] = kAdmin;
        fake.secret[2] = kReset;
    }

    unsigned bcd_device = 0x0100; /* the USB release number: firmware 1.0 */
    Key key;
    PublicKeyFile pub;
    FakeDevice fake;
    std::string port;
    std::atomic<bool> plugged{true}; /* in the USB list and the port exists */
    std::atomic<bool> broken{false}; /* the port fails while it is open (the cable is pulled) */
    std::atomic<bool> busy{false};   /* another program holds the port */
    std::atomic<int> opens{0};       /* how often the port was opened */
    std::atomic<int> open_now{0};
};

struct World {
    std::vector<std::unique_ptr<Unit>> units;

    Unit &add() {
        units.emplace_back(new Unit(static_cast<int>(units.size())));
        return *units.back();
    }
};

class Link : public Transport {
public:
    explicit Link(Unit &u) : u_(u) { u_.open_now++; }

    ~Link() override { u_.open_now--; }

    size_t read(uint8_t *buf, size_t n, int timeout_ms) override {
        if (u_.broken) {
            throw IoError("device unplugged");
        }
        return u_.fake.read(buf, n, timeout_ms);
    }

    void write(ByteView d) override {
        if (u_.broken) {
            throw IoError("device unplugged");
        }
        u_.fake.write(d);
    }

    void discard_input(int quiet_ms) override { u_.fake.discard_input(quiet_ms); }

private:
    Unit &u_;
};

class FakeProvider : public DeviceProvider {
public:
    explicit FakeProvider(World &w) : w_(w) {}

    std::vector<UsbDevice> list_devices() override {
        std::vector<UsbDevice> v;
        for (auto &u : w_.units) {
            if (!u->plugged) {
                continue;
            }
            UsbDevice d;
            d.serial = u->pub.serial();
            d.port = u->port;
            apply_firmware_version(d, u->bcd_device);
            v.push_back(d);
        }
        return v;
    }

    std::unique_ptr<Transport> open_transport(const std::string &port) override {
        for (auto &u : w_.units) {
            if (u->port != port) {
                continue;
            }
            if (!u->plugged) {
                throw IoError("cannot open " + port + ": No such file or directory");
            }
            if (u->busy) {
                throw PortBusyError("cannot open " + port + ": the port is busy");
            }
            u->opens++;
            return std::unique_ptr<Transport>(new Link(*u));
        }
        throw IoError("cannot open " + port + ": No such file or directory");
    }

private:
    World &w_;
};

/* An initialised module with n devices. */
struct Rig {
    explicit Rig(int n, bool init = true) {
        for (int i = 0; i < n; i++) {
            world.add();
        }
        CK_INTERFACE_PTR i = nullptr;
        CK_VERSION v = {3, 2};
        C_GetInterface(nullptr, &v, &i, 0);
        f = static_cast<CK_FUNCTION_LIST_3_2 *>(i->pFunctionList);
        if (init) {
            start();
        }
    }

    void start() {
        Config config;
        config.log_path = log_path;
        for (auto &u : world.units) {
            config.keys.push_back(u->pub);
        }
        testing::install(std::unique_ptr<DeviceProvider>(new FakeProvider(world)), config);
        started = f->C_Initialize(nullptr) == CKR_OK;
    }

    ~Rig() {
        if (started) {
            f->C_Finalize(nullptr);
        }
        testing::clear();
    }

    CK_SLOT_ID slot_of(const Unit &u) {
        CK_ULONG n = 0;
        f->C_GetSlotList(CK_FALSE, nullptr, &n);
        std::vector<CK_SLOT_ID> ids(n);
        f->C_GetSlotList(CK_FALSE, ids.data(), &n);
        for (CK_SLOT_ID id : ids) {
            CK_TOKEN_INFO t;
            if (f->C_GetTokenInfo(id, &t) == CKR_OK && std::memcmp(t.serialNumber, u.pub.serial().data(), 16) == 0) {
                return id;
            }
        }
        return 0;
    }

    CK_SESSION_HANDLE open(CK_SLOT_ID slot) {
        CK_SESSION_HANDLE h = 0;
        f->C_OpenSession(slot, CKF_SERIAL_SESSION, nullptr, nullptr, &h);
        return h;
    }

    CK_RV login(CK_SESSION_HANDLE h, const std::string &pin) {
        return f->C_Login(h, CKU_USER, reinterpret_cast<CK_UTF8CHAR_PTR>(const_cast<char *>(pin.data())), pin.size());
    }

    World world;
    std::string log_path; /* for the log of the module, set it before start() */
    CK_FUNCTION_LIST_3_2 *f = nullptr;
    bool started = false;
};

inline std::string text(const CK_UTF8CHAR *p, size_t n) {
    std::string s(reinterpret_cast<const char *>(p), n);
    while (!s.empty() && s.back() == ' ') {
        s.pop_back();
    }
    return s;
}

inline void wait_ms(int ms) {
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}
