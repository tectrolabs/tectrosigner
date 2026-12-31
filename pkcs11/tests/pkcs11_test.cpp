/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/* Tests of the PKCS#11 module with fake devices: the slots, tokens, sessions, login and random data. The module is the
 * same code as the shared library. */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "branding.h"
#include "rig.h"

/* ---- the tests ---- */

/* all three work before C_Initialize */
static void test_interface_list() {
    CK_ULONG n = 0;
    check_rv(C_GetInterfaceList(nullptr, &n), CKR_OK, "C_GetInterfaceList counts");
    check(n == 3, "three interfaces");
    CK_INTERFACE list[3];
    CK_ULONG small = 2;
    check_rv(C_GetInterfaceList(list, &small), CKR_BUFFER_TOO_SMALL, "a list that is too small");
    check(small == 3, "and it says how many");
    n = 3;
    check_rv(C_GetInterfaceList(list, &n), CKR_OK, "C_GetInterfaceList fills the list");
    const unsigned want[3][2] = {{3, 2}, {3, 0}, {2, 40}};
    for (int i = 0; i < 3; i++) {
        const CK_VERSION *v = static_cast<const CK_VERSION *>(list[i].pFunctionList);
        check(std::strcmp(list[i].pInterfaceName, "PKCS 11") == 0, "the interface name is PKCS 11");
        check(v->major == want[i][0] && v->minor == want[i][1], "the version of interface " + std::to_string(i));
        check(list[i].flags == 0, "no fork safe flag is claimed");
    }
}

static void test_get_interface() {
    CK_INTERFACE_PTR p = nullptr;
    check_rv(C_GetInterface(nullptr, nullptr, &p, 0), CKR_OK, "the default interface");
    check(p && static_cast<const CK_VERSION *>(p->pFunctionList)->major == 3 &&
                  static_cast<const CK_VERSION *>(p->pFunctionList)->minor == 2,
          "the default is 3.2");
    CK_VERSION v30 = {3, 0};
    check_rv(C_GetInterface(reinterpret_cast<CK_UTF8CHAR_PTR>(const_cast<char *>("PKCS 11")), &v30, &p, 0), CKR_OK,
             "interface 3.0 by name");
    check(p && static_cast<const CK_VERSION *>(p->pFunctionList)->minor == 0, "it is 3.0");
    CK_VERSION v99 = {9, 9};
    check_rv(C_GetInterface(nullptr, &v99, &p, 0), CKR_FUNCTION_FAILED, "an unknown version");
    check(p == nullptr, "and no interface");
    check_rv(C_GetInterface(reinterpret_cast<CK_UTF8CHAR_PTR>(const_cast<char *>("Vendor X")), nullptr, &p, 0),
             CKR_FUNCTION_FAILED, "an unknown name");
    check_rv(C_GetInterface(nullptr, nullptr, &p, CKF_INTERFACE_FORK_SAFE), CKR_FUNCTION_FAILED,
             "the fork safe flag is not offered");
    check_rv(C_GetInterface(nullptr, nullptr, nullptr, 0), CKR_ARGUMENTS_BAD, "no place for the answer");

    CK_FUNCTION_LIST_PTR l240 = nullptr;
    check_rv(C_GetFunctionList(&l240), CKR_OK, "C_GetFunctionList");
    check(l240 && l240->version.major == 2 && l240->version.minor == 40, "its list is 2.40");
    check_rv(C_GetFunctionList(nullptr), CKR_ARGUMENTS_BAD, "C_GetFunctionList without a place");
}

/* every entry of every list is a function: the lists have 68, 92 and 104 of them in a row after the version */
static void test_function_list_sizes() {
    CK_VERSION v30 = {3, 0};
    Rig r(0, false);
    CK_INTERFACE_PTR i32 = nullptr, i30 = nullptr, i240 = nullptr;
    CK_VERSION v32 = {3, 2}, v240 = {2, 40};
    C_GetInterface(nullptr, &v32, &i32, 0);
    C_GetInterface(nullptr, &v30, &i30, 0);
    C_GetInterface(nullptr, &v240, &i240, 0);
    auto count_entries = [](const void *list, size_t first_offset, size_t entries) {
        const void *const *e = reinterpret_cast<const void *const *>(static_cast<const char *>(list) + first_offset);
        size_t nonnull = 0;
        for (size_t k = 0; k < entries; k++) {
            nonnull += e[k] != nullptr;
        }
        return nonnull;
    };
    check(count_entries(i240->pFunctionList, offsetof(CK_FUNCTION_LIST, C_Initialize), 68) == 68,
          "the 2.40 list has 68 functions");
    check(count_entries(i30->pFunctionList, offsetof(CK_FUNCTION_LIST_3_0, C_Initialize), 92) == 92,
          "the 3.0 list has 92 functions");
    check(count_entries(i32->pFunctionList, offsetof(CK_FUNCTION_LIST_3_2, C_Initialize), 104) == 104,
          "the 3.2 list has 104 functions");
}

static void test_interfaces_and_lists() {
    test_interface_list();
    test_get_interface();
    test_function_list_sizes();
}

static void test_initialize() {
    Rig r(0, false);
    CK_INFO info;
    check_rv(r.f->C_GetInfo(&info), CKR_CRYPTOKI_NOT_INITIALIZED, "C_GetInfo before C_Initialize");
    CK_ULONG n = 0;
    check_rv(r.f->C_GetSlotList(CK_FALSE, nullptr, &n), CKR_CRYPTOKI_NOT_INITIALIZED,
             "C_GetSlotList before C_Initialize");
    check_rv(r.f->C_Finalize(nullptr), CKR_CRYPTOKI_NOT_INITIALIZED, "C_Finalize before C_Initialize");
    check_rv(r.f->C_InitToken(0, nullptr, 0, nullptr), CKR_CRYPTOKI_NOT_INITIALIZED,
             "a refused function before C_Initialize");
    check_rv(r.f->C_Encrypt(0, nullptr, 0, nullptr, nullptr), CKR_CRYPTOKI_NOT_INITIALIZED,
             "an unsupported function before C_Initialize");

    CK_C_INITIALIZE_ARGS a;
    std::memset(&a, 0, sizeof a);
    a.pReserved = &a;
    check_rv(r.f->C_Initialize(&a), CKR_ARGUMENTS_BAD, "pReserved must be NULL");
    std::memset(&a, 0, sizeof a);
    a.LockMutex = reinterpret_cast<CK_LOCKMUTEX>(&test_initialize);
    check_rv(r.f->C_Initialize(&a), CKR_ARGUMENTS_BAD, "only some of the mutex functions");
    std::memset(&a, 0, sizeof a);
    a.flags = CKF_OS_LOCKING_OK;
    r.start();
    check(r.started, "C_Initialize with the OS locking flag is accepted");
    check_rv(r.f->C_Initialize(nullptr), CKR_CRYPTOKI_ALREADY_INITIALIZED, "a second C_Initialize");
    check_rv(r.f->C_Finalize(&a), CKR_ARGUMENTS_BAD, "C_Finalize with a pointer");

    check_rv(r.f->C_GetInfo(nullptr), CKR_ARGUMENTS_BAD, "C_GetInfo without a place");
    check_rv(r.f->C_GetInfo(&info), CKR_OK, "C_GetInfo");
    check(info.cryptokiVersion.major == 3 && info.cryptokiVersion.minor == 2, "Cryptoki 3.2");
    check(text(info.manufacturerID, 32) == branding::kManufacturer, "the manufacturer");
    check(text(info.libraryDescription, 32) == branding::library_description(), "the description");
    check(info.flags == 0, "no flags");

    check_rv(r.f->C_Finalize(nullptr), CKR_OK, "C_Finalize");
    r.started = false;
    check_rv(r.f->C_Finalize(nullptr), CKR_CRYPTOKI_NOT_INITIALIZED, "a second C_Finalize");
    r.start();
    check(r.started, "the module can be initialised again after C_Finalize");
}

static void test_slots_and_tokens() {
    { /* no devices */
        Rig r(0);
        CK_ULONG n = 99;
        check_rv(r.f->C_GetSlotList(CK_TRUE, nullptr, &n), CKR_OK, "slot list without devices");
        check(n == 0, "no slots");
    }
    Rig r(3);
    CK_ULONG n = 0;
    check_rv(r.f->C_GetSlotList(CK_TRUE, nullptr, &n), CKR_OK, "slot count");
    check(n == 3, "three devices, three slots");
    CK_SLOT_ID ids[3];
    CK_ULONG small = 2;
    check_rv(r.f->C_GetSlotList(CK_TRUE, ids, &small), CKR_BUFFER_TOO_SMALL, "a slot list that is too small");
    check(small == 3, "it says 3");
    check_rv(r.f->C_GetSlotList(CK_TRUE, ids, &n), CKR_OK, "slot list");
    check(ids[0] == 1 && ids[1] == 2 && ids[2] == 3, "the slot numbers are 1, 2, 3");
    check_rv(r.f->C_GetSlotList(CK_TRUE, nullptr, nullptr), CKR_ARGUMENTS_BAD, "no place for the count");

    /* the first scan numbers the devices in the order of their serials */
    std::vector<std::string> serials;
    for (auto &u : r.world.units) {
        serials.push_back(u->pub.serial());
    }
    std::sort(serials.begin(), serials.end());
    for (int k = 0; k < 3; k++) {
        CK_TOKEN_INFO t;
        check_rv(r.f->C_GetTokenInfo(ids[k], &t), CKR_OK, "token info of slot " + std::to_string(ids[k]));
        check(std::memcmp(t.serialNumber, serials[k].data(), 16) == 0,
              "slot " + std::to_string(k + 1) + " is the device with the " + std::to_string(k + 1) + ". serial");
    }

    /* the content of slot info and token info */
    Unit &u = *r.world.units[0];
    const CK_SLOT_ID id = r.slot_of(u);
    CK_SLOT_INFO si;
    check_rv(r.f->C_GetSlotInfo(id, &si), CKR_OK, "slot info");
    check(si.hardwareVersion.major == 1 && si.hardwareVersion.minor == 0,
          "slot info: the hardware version is 1.0 before the device was read");
    check((si.flags & CKF_TOKEN_PRESENT) && (si.flags & CKF_REMOVABLE_DEVICE) && (si.flags & CKF_HW_SLOT),
          "slot flags");
    check(text(si.manufacturerID, 32) == branding::kManufacturer, "slot manufacturer");
    check(text(si.slotDescription, 64) == branding::slot_description(u.pub.serial()), "slot description");
    CK_TOKEN_INFO ti;
    check_rv(r.f->C_GetTokenInfo(id, &ti), CKR_OK, "token info");
    check(text(ti.label, 32) == branding::token_label(u.pub.serial()), "token label");
    check(text(ti.serialNumber, 16) == u.pub.serial(), "token serial is the device serial");
    check(text(ti.manufacturerID, 32) == branding::kManufacturer, "token manufacturer");
    check(text(ti.model, 16) == branding::kProduct, "token model");
    check((ti.flags & CKF_RNG) && (ti.flags & CKF_LOGIN_REQUIRED) && (ti.flags & CKF_WRITE_PROTECTED),
          "RNG, login required, write protected");
    check((ti.flags & CKF_TOKEN_INITIALIZED) && (ti.flags & CKF_USER_PIN_INITIALIZED), "a Ready device is initialised");
    check(!(ti.flags & CKF_ERROR_STATE) && !(ti.flags & CKF_USER_PIN_LOCKED) && !(ti.flags & CKF_USER_PIN_FINAL_TRY),
          "no error and no PIN warning");
    check(ti.ulMinPinLen == 8 && ti.ulMaxPinLen == 64, "PIN length 8 to 64");
    check(ti.ulMaxRwSessionCount == 0 && ti.ulRwSessionCount == 0, "no read-write sessions");
    check(ti.ulMaxSessionCount == CK_EFFECTIVELY_INFINITE && ti.ulSessionCount == 0, "no sessions yet");
    check(ti.firmwareVersion.major == 1 && ti.firmwareVersion.minor == 5,
          "the firmware version of the device (1.5 for the fake)");
    check(ti.hardwareVersion.major == 1 && ti.hardwareVersion.minor == 0,
          "the hardware version is always 1.0 (kHardwareVersionMajor and kHardwareVersionMinor)");
    CK_SLOT_INFO si_known;
    check_rv(r.f->C_GetSlotInfo(id, &si_known), CKR_OK, "slot info after the token info");
    check(si_known.hardwareVersion.major == 1 && si_known.hardwareVersion.minor == 0 &&
                  si_known.firmwareVersion.major == 1 && si_known.firmwareVersion.minor == 5,
          "the slot info has the same versions");
    check(u.opens == 1 && u.open_now == 0, "token info used the port briefly and closed it");

    check_rv(r.f->C_GetSlotInfo(77, &si), CKR_SLOT_ID_INVALID, "an unknown slot");
    check_rv(r.f->C_GetTokenInfo(77, &ti), CKR_SLOT_ID_INVALID, "an unknown slot for token info");
    check_rv(r.f->C_GetSlotInfo(id, nullptr), CKR_ARGUMENTS_BAD, "slot info without a place");
}

/* a device of a newer model (another major version of the firmware) is not shown */
static void test_newer_model() {
    Rig r(2, false);
    r.world.units[1]->bcd_device = 0x0200;
    r.start();
    CK_ULONG n = 0;
    check_rv(r.f->C_GetSlotList(CK_TRUE, nullptr, &n), CKR_OK, "slot list with a newer model");
    check(n == 1, "only the device of the known model is a slot");
    CK_SLOT_ID id = 0;
    CK_ULONG one = 1;
    r.f->C_GetSlotList(CK_TRUE, &id, &one);
    CK_TOKEN_INFO t;
    check_rv(r.f->C_GetTokenInfo(id, &t), CKR_OK, "token info");
    check(std::memcmp(t.serialNumber, r.world.units[0]->pub.serial().data(), 16) == 0, "it is the first device");
}

static void test_token_flags_by_state() {
    { /* a device that is not set up */
        Rig r(1);
        r.world.units[0]->fake.state = 0;
        CK_TOKEN_INFO t;
        check_rv(r.f->C_GetTokenInfo(r.slot_of(*r.world.units[0]), &t), CKR_OK,
                 "token info of an Uninitialized device");
        check(!(t.flags & CKF_TOKEN_INITIALIZED) && !(t.flags & CKF_USER_PIN_INITIALIZED),
              "an Uninitialized device is not initialised");
    }
    { /* a device with damaged data */
        Rig r(1);
        r.world.units[0]->fake.state = 3;
        CK_TOKEN_INFO t;
        check_rv(r.f->C_GetTokenInfo(r.slot_of(*r.world.units[0]), &t), CKR_OK, "token info of a Tampered device");
        check((t.flags & CKF_ERROR_STATE) != 0 && (t.flags & CKF_TOKEN_INITIALIZED) &&
                      !(t.flags & CKF_USER_PIN_INITIALIZED),
              "a Tampered device shows the error state");
    }
}

static void test_mechanisms() {
    Rig r(1);
    const CK_SLOT_ID id = r.slot_of(*r.world.units[0]);
    CK_ULONG n = 0;
    check_rv(r.f->C_GetMechanismList(id, nullptr, &n), CKR_OK, "mechanism count");
    check(n == 1, "one mechanism");
    CK_MECHANISM_TYPE m[2] = {0, 0};
    CK_ULONG zero = 0;
    check_rv(r.f->C_GetMechanismList(id, m, &zero), CKR_BUFFER_TOO_SMALL, "no room for the mechanism");
    n = 2;
    check_rv(r.f->C_GetMechanismList(id, m, &n), CKR_OK, "mechanism list");
    check(n == 1 && m[0] == CKM_ML_DSA, "it is CKM_ML_DSA");
    CK_MECHANISM_INFO mi;
    check_rv(r.f->C_GetMechanismInfo(id, CKM_ML_DSA, &mi), CKR_OK, "mechanism info");
    check(mi.ulMinKeySize == 2592 && mi.ulMaxKeySize == 2592, "key size 2592 bytes");
    check((mi.flags & CKF_SIGN) && (mi.flags & CKF_VERIFY) && (mi.flags & CKF_HW), "sign, verify, hardware");
    check_rv(r.f->C_GetMechanismInfo(id, CKM_HASH_ML_DSA, &mi), CKR_MECHANISM_INVALID,
             "the pre-hash mechanism is not offered");
    check_rv(r.f->C_GetMechanismInfo(id, CKM_ML_DSA_KEY_PAIR_GEN, &mi), CKR_MECHANISM_INVALID,
             "key pair generation is not offered");
    check_rv(r.f->C_GetMechanismInfo(id, CKM_RSA_PKCS, &mi), CKR_MECHANISM_INVALID, "another mechanism");
    check_rv(r.f->C_GetMechanismList(99, nullptr, &n), CKR_SLOT_ID_INVALID, "mechanisms of an unknown slot");
}

static void test_sessions() {
    Rig r(2);
    Unit &u = *r.world.units[0];
    Unit &w = *r.world.units[1];
    const CK_SLOT_ID id = r.slot_of(u);
    const CK_SLOT_ID id2 = r.slot_of(w);
    CK_SESSION_HANDLE h = 0;

    check_rv(r.f->C_OpenSession(id, 0, nullptr, nullptr, &h), CKR_SESSION_PARALLEL_NOT_SUPPORTED,
             "a session without the serial flag");
    check_rv(r.f->C_OpenSession(id, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &h),
             CKR_TOKEN_WRITE_PROTECTED, "a read-write session");
    check_rv(r.f->C_OpenSession(55, CKF_SERIAL_SESSION, nullptr, nullptr, &h), CKR_SLOT_ID_INVALID, "an unknown slot");
    check_rv(r.f->C_OpenSession(id, CKF_SERIAL_SESSION, nullptr, nullptr, nullptr), CKR_ARGUMENTS_BAD,
             "no place for the handle");
    check(u.opens == 1, "the refused sessions did not open the port (only the token info did)");

    const int opens_before = u.opens;
    CK_SESSION_HANDLE a = 0, b = 0, c = 0;
    check_rv(r.f->C_OpenSession(id, CKF_SERIAL_SESSION, nullptr, nullptr, &a), CKR_OK, "session a");
    check_rv(r.f->C_OpenSession(id, CKF_SERIAL_SESSION, nullptr, nullptr, &b), CKR_OK, "session b");
    check_rv(r.f->C_OpenSession(id2, CKF_SERIAL_SESSION, nullptr, nullptr, &c), CKR_OK, "a session on the other token");
    check(a != 0 && b != 0 && a != b && c != a && c != b, "the handles differ");
    check(u.opens == opens_before + 1 && u.open_now == 1, "two sessions share one port");
    check(w.open_now == 1, "the other token has its own port");

    CK_SESSION_INFO si;
    check_rv(r.f->C_GetSessionInfo(a, &si), CKR_OK, "session info");
    check(si.slotID == id && si.state == CKS_RO_PUBLIC_SESSION && si.flags == CKF_SERIAL_SESSION &&
                  si.ulDeviceError == 0,
          "a public read-only session");
    CK_TOKEN_INFO ti;
    r.f->C_GetTokenInfo(id, &ti);
    check(ti.ulSessionCount == 2, "the token counts two sessions");
    check_rv(r.f->C_GetSessionInfo(9999, &si), CKR_SESSION_HANDLE_INVALID, "an unknown session");
    check_rv(r.f->C_GetSessionInfo(a, nullptr), CKR_ARGUMENTS_BAD, "session info without a place");
    check_rv(r.f->C_SessionCancel(a, 0), CKR_OK, "C_SessionCancel with nothing to cancel");
    check_rv(r.f->C_SessionCancel(9999, 0), CKR_SESSION_HANDLE_INVALID, "C_SessionCancel on an unknown session");

    check_rv(r.f->C_CloseSession(a), CKR_OK, "close a");
    check(u.open_now == 1, "the port stays open while a session is left");
    check_rv(r.f->C_CloseSession(a), CKR_SESSION_HANDLE_INVALID, "close a again");
    check_rv(r.f->C_CloseSession(b), CKR_OK, "close b");
    check(u.open_now == 0, "the port is closed with the last session");
    check_rv(r.f->C_CloseAllSessions(id2), CKR_OK, "close all sessions of the other token");
    check(w.open_now == 0, "and its port is closed");
    check_rv(r.f->C_GetSessionInfo(c, &si), CKR_SESSION_HANDLE_INVALID, "its session is gone");
    check_rv(r.f->C_CloseAllSessions(99), CKR_SLOT_ID_INVALID, "close all on an unknown slot");

    /* a port that is busy */
    u.busy = true;
    check_rv(r.f->C_OpenSession(id, CKF_SERIAL_SESSION, nullptr, nullptr, &h), CKR_DEVICE_ERROR,
             "a session on a port that another program holds");
    u.busy = false;
    check_rv(r.f->C_OpenSession(id, CKF_SERIAL_SESSION, nullptr, nullptr, &h), CKR_OK,
             "and it works when the port is free again");
    r.f->C_CloseSession(h);
}

static void test_login() {
    Rig r(1);
    Unit &u = *r.world.units[0];
    const CK_SLOT_ID id = r.slot_of(u);
    CK_SESSION_HANDLE a = r.open(id), b = r.open(id);
    CK_SESSION_INFO si;

    check_rv(r.login(9999, kUser), CKR_SESSION_HANDLE_INVALID, "login on an unknown session");
    check_rv(r.f->C_Login(a, CKU_SO, reinterpret_cast<CK_UTF8CHAR_PTR>(const_cast<char *>(kAdmin.data())),
                          kAdmin.size()),
             CKR_USER_TYPE_INVALID, "no SO login");
    check_rv(r.f->C_Login(a, CKU_CONTEXT_SPECIFIC, reinterpret_cast<CK_UTF8CHAR_PTR>(const_cast<char *>(kUser.data())),
                          kUser.size()),
             CKR_OPERATION_NOT_INITIALIZED, "no context specific login");
    check_rv(r.f->C_Login(a, CKU_USER, nullptr, 12), CKR_ARGUMENTS_BAD, "a PIN pointer that is NULL");
    const int frames = u.fake.frames_opened;
    check_rv(r.login(a, "short"), CKR_PIN_LEN_RANGE, "a PIN of 5 bytes");
    check_rv(r.login(a, std::string(65, 'x')), CKR_PIN_LEN_RANGE, "a PIN of 65 bytes");
    check(u.fake.frames_opened == frames && u.fake.counter[0] == 0, "nothing was sent to the device for them");
    check_rv(r.f->C_Logout(a), CKR_USER_NOT_LOGGED_IN, "logout when not logged in");

    check_rv(r.login(a, "wrong-user-pin"), CKR_PIN_INCORRECT, "a wrong PIN");
    check(u.fake.counter[0] == 1, "it used exactly one try");
    check_rv(r.login(a, "wrong-user-pin"), CKR_PIN_INCORRECT, "a second wrong PIN");
    check(u.fake.counter[0] == 2, "and one more");

    check_rv(r.login(a, kUser), CKR_OK, "the right PIN");
    check(u.fake.counter[0] == 0 && u.fake.role[0], "the device counted the login");
    check_rv(r.f->C_GetSessionInfo(a, &si), CKR_OK, "session info after the login");
    check(si.state == CKS_RO_USER_FUNCTIONS, "session a is logged in");
    check_rv(r.f->C_GetSessionInfo(b, &si), CKR_OK, "session info of b");
    check(si.state == CKS_RO_USER_FUNCTIONS, "the login of a counts for b as well, it belongs to the token");
    check_rv(r.login(b, kUser), CKR_USER_ALREADY_LOGGED_IN, "a second login");
    const int counter_now = u.fake.counter[0];
    check(counter_now == 0, "and it did not touch the counter");

    check_rv(r.f->C_Logout(b), CKR_OK, "logout from another session");
    check(!u.fake.role[0], "the device role is gone");
    check_rv(r.f->C_GetSessionInfo(a, &si), CKR_OK, "session info after the logout");
    check(si.state == CKS_RO_PUBLIC_SESSION, "everything is public again");
    check_rv(r.f->C_Logout(a), CKR_USER_NOT_LOGGED_IN, "logout twice");

    /* closing the last session logs out */
    check_rv(r.login(a, kUser), CKR_OK, "login again");
    r.f->C_CloseSession(a);
    check(u.fake.role[0], "one session is left, the login stays");
    r.f->C_CloseSession(b);
    check(!u.fake.role[0] && u.open_now == 0, "the last session logs out and closes the port");
    CK_SESSION_HANDLE c = r.open(id);
    r.f->C_GetSessionInfo(c, &si);
    check(si.state == CKS_RO_PUBLIC_SESSION, "a new session starts logged out");
    r.f->C_CloseSession(c);
}

static void test_login_blocking_and_states() {
    { /* tries left show in the token flags, then the PIN is blocked */
        Rig r(1);
        Unit &u = *r.world.units[0];
        const CK_SLOT_ID id = r.slot_of(u);
        CK_SESSION_HANDLE a = r.open(id);
        CK_TOKEN_INFO ti;
        for (int i = 0; i < 7; i++) {
            r.login(a, "wrong-user-pin");
        }
        r.f->C_GetTokenInfo(id, &ti);
        check((ti.flags & CKF_USER_PIN_COUNT_LOW) && !(ti.flags & CKF_USER_PIN_FINAL_TRY), "3 tries left: count low");
        for (int i = 0; i < 2; i++) {
            r.login(a, "wrong-user-pin");
        }
        r.f->C_GetTokenInfo(id, &ti);
        check((ti.flags & CKF_USER_PIN_FINAL_TRY) != 0, "1 try left: final try");
        check_rv(r.login(a, "wrong-user-pin"), CKR_PIN_INCORRECT, "the tenth wrong PIN");
        check(u.fake.counter[0] == 10, "the device counted ten");
        check_rv(r.login(a, kUser), CKR_PIN_LOCKED, "the PIN is blocked, even the right one");
        r.f->C_GetTokenInfo(id, &ti);
        check((ti.flags & CKF_USER_PIN_LOCKED) != 0, "the token flag says locked");
        check_rv(r.login(a, kUser), CKR_PIN_LOCKED, "still blocked");
        check(u.fake.counter[0] == 10, "and no more tries were used");
        r.f->C_CloseSession(a);
    }
    { /* a device that is not set up */
        Rig r(1);
        Unit &u = *r.world.units[0];
        u.fake.state = 0;
        CK_SESSION_HANDLE a = r.open(r.slot_of(u));
        check(a != 0, "a session on an Uninitialized device");
        check_rv(r.login(a, kUser), CKR_USER_PIN_NOT_INITIALIZED, "login on an Uninitialized device");
        r.f->C_CloseSession(a);
    }
    { /* a device in another state */
        Rig r(1);
        Unit &u = *r.world.units[0];
        u.fake.state = 3;
        CK_SESSION_HANDLE a = r.open(r.slot_of(u));
        check_rv(r.login(a, kUser), CKR_DEVICE_ERROR, "login on a Tampered device");
        r.f->C_CloseSession(a);
    }
}

static void test_random() {
    Rig r(2);
    Unit &u = *r.world.units[0];
    const CK_SLOT_ID id = r.slot_of(u);
    CK_SESSION_HANDLE h = r.open(id);
    check_rv(r.f->C_GenerateRandom(h, nullptr, 0), CKR_OK, "zero bytes");
    check_rv(r.f->C_GenerateRandom(h, nullptr, 5), CKR_ARGUMENTS_BAD, "bytes into NULL");
    check_rv(r.f->C_GenerateRandom(9999, nullptr, 0), CKR_SESSION_HANDLE_INVALID, "an unknown session");
    const int frames_before = u.fake.frames_opened;
    uint8_t a[32] = {0}, b[32] = {0};
    check_rv(r.f->C_GenerateRandom(h, a, sizeof a), CKR_OK, "32 bytes without a login");
    check_rv(r.f->C_GenerateRandom(h, b, sizeof b), CKR_OK, "32 more bytes");
    check(std::memcmp(a, b, 32) != 0 && std::any_of(a, a + 32, [](uint8_t x) { return x != 0; }),
          "the bytes differ and are not zero");
    check(u.fake.frames_opened == frames_before + 2, "each request took one block of the device");

    for (size_t n : {1u, 16000u, 16001u, 40000u}) {
        std::vector<uint8_t> v(n + 1, 0xAA);
        check_rv(r.f->C_GenerateRandom(h, v.data(), n), CKR_OK, "a request of " + std::to_string(n) + " bytes");
        check(v[n] == 0xAA, "nothing was written past the end for " + std::to_string(n));
    }
    std::vector<uint8_t> big(100, 0);
    check_rv(r.f->C_GenerateRandom(h, big.data(), 16u * 1024u * 1024u + 1u), CKR_DATA_LEN_RANGE, "more than 16 MiB");

    u.fake.health_status = 4;
    check_rv(r.f->C_GenerateRandom(h, a, sizeof a), CKR_DEVICE_ERROR, "a failed health test");
    u.fake.health_status = 0;
    check_rv(r.f->C_GenerateRandom(h, a, sizeof a), CKR_OK, "and it works again when the test passes");
    r.f->C_CloseSession(h);
}

static void test_refusals() {
    Rig r(1);
    const CK_SLOT_ID id = r.slot_of(*r.world.units[0]);
    CK_SESSION_HANDLE h = r.open(id);
    CK_ULONG ul = 0;
    CK_OBJECT_HANDLE oh = 0;
    CK_MECHANISM mech = {CKM_ML_DSA, nullptr, 0};

    check_rv(r.f->C_InitToken(id, nullptr, 0, nullptr), CKR_TOKEN_WRITE_PROTECTED, "C_InitToken");
    check_rv(r.f->C_InitPIN(h, nullptr, 0), CKR_TOKEN_WRITE_PROTECTED, "C_InitPIN");
    check_rv(r.f->C_SetPIN(h, nullptr, 0, nullptr, 0), CKR_TOKEN_WRITE_PROTECTED, "C_SetPIN");
    check_rv(r.f->C_CreateObject(h, nullptr, 0, &oh), CKR_TOKEN_WRITE_PROTECTED, "C_CreateObject");
    check_rv(r.f->C_CopyObject(h, 1, nullptr, 0, &oh), CKR_TOKEN_WRITE_PROTECTED, "C_CopyObject");
    check_rv(r.f->C_DestroyObject(h, 1), CKR_TOKEN_WRITE_PROTECTED, "C_DestroyObject");
    check_rv(r.f->C_SetAttributeValue(h, 1, nullptr, 0), CKR_TOKEN_WRITE_PROTECTED, "C_SetAttributeValue");
    check_rv(r.f->C_GenerateKey(h, &mech, nullptr, 0, &oh), CKR_TOKEN_WRITE_PROTECTED, "C_GenerateKey");
    check_rv(r.f->C_GenerateKeyPair(h, &mech, nullptr, 0, nullptr, 0, &oh, &oh), CKR_TOKEN_WRITE_PROTECTED,
             "C_GenerateKeyPair");
    check_rv(r.f->C_SeedRandom(h, nullptr, 0), CKR_RANDOM_SEED_NOT_SUPPORTED, "C_SeedRandom");
    check_rv(r.f->C_GetFunctionStatus(h), CKR_FUNCTION_NOT_PARALLEL, "C_GetFunctionStatus");
    check_rv(r.f->C_CancelFunction(h), CKR_FUNCTION_NOT_PARALLEL, "C_CancelFunction");

    check_rv(r.f->C_EncryptInit(h, &mech, 1), CKR_FUNCTION_NOT_SUPPORTED, "C_EncryptInit");
    check_rv(r.f->C_DecryptInit(h, &mech, 1), CKR_FUNCTION_NOT_SUPPORTED, "C_DecryptInit");
    check_rv(r.f->C_DigestInit(h, &mech), CKR_FUNCTION_NOT_SUPPORTED, "C_DigestInit");
    check_rv(r.f->C_SignRecoverInit(h, &mech, 1), CKR_FUNCTION_NOT_SUPPORTED, "C_SignRecoverInit");
    check_rv(r.f->C_DigestUpdate(h, nullptr, 0), CKR_FUNCTION_NOT_SUPPORTED, "C_DigestUpdate");
    check_rv(r.f->C_VerifyRecoverInit(h, &mech, 1), CKR_FUNCTION_NOT_SUPPORTED, "C_VerifyRecoverInit");
    check_rv(r.f->C_WrapKey(h, &mech, 1, 1, nullptr, &ul), CKR_FUNCTION_NOT_SUPPORTED, "C_WrapKey");
    check_rv(r.f->C_UnwrapKey(h, &mech, 1, nullptr, 0, nullptr, 0, &oh), CKR_FUNCTION_NOT_SUPPORTED, "C_UnwrapKey");
    check_rv(r.f->C_DeriveKey(h, &mech, 1, nullptr, 0, &oh), CKR_FUNCTION_NOT_SUPPORTED, "C_DeriveKey");
    check_rv(r.f->C_GetOperationState(h, nullptr, &ul), CKR_FUNCTION_NOT_SUPPORTED, "C_GetOperationState");
    check_rv(r.f->C_LoginUser(h, CKU_USER, nullptr, 0, nullptr, 0), CKR_FUNCTION_NOT_SUPPORTED, "C_LoginUser");
    check_rv(r.f->C_EncapsulateKey(h, &mech, 1, nullptr, 0, nullptr, &ul, &oh), CKR_FUNCTION_NOT_SUPPORTED,
             "C_EncapsulateKey");
    check_rv(r.f->C_AsyncJoin(h, nullptr, 0, nullptr, 0), CKR_FUNCTION_NOT_SUPPORTED, "C_AsyncJoin");
    r.f->C_CloseSession(h);
}

static void test_unplug_and_replug() {
    Rig r(2);
    Unit &u = *r.world.units[0];
    Unit &w = *r.world.units[1];
    const CK_SLOT_ID id = r.slot_of(u);
    const CK_SLOT_ID id2 = r.slot_of(w);

    /* a device that is unplugged while a session is open */
    CK_SESSION_HANDLE h = r.open(id), h2 = r.open(id2);
    check_rv(r.login(h, kUser), CKR_OK, "login before the cable is pulled");
    uint8_t buf[16];
    check_rv(r.f->C_GenerateRandom(h, buf, sizeof buf), CKR_OK, "random data before");
    u.broken = true;
    check_rv(r.f->C_GenerateRandom(h, buf, sizeof buf), CKR_DEVICE_REMOVED, "random data after the cable is pulled");
    check_rv(r.f->C_GenerateRandom(h, buf, sizeof buf), CKR_DEVICE_REMOVED, "and for every later call");
    CK_SESSION_INFO si;
    check_rv(r.f->C_GetSessionInfo(h, &si), CKR_DEVICE_REMOVED, "session info of a lost session");
    check_rv(r.login(h, kUser), CKR_DEVICE_REMOVED, "login on a lost session");
    check_rv(r.f->C_GenerateRandom(h2, buf, sizeof buf), CKR_OK, "the other token is not affected");
    check(u.open_now == 0, "the lost port was closed");
    u.plugged = false;
    u.broken = false;

    CK_ULONG n = 0;
    r.f->C_GetSlotList(CK_TRUE, nullptr, &n);
    check(n == 1, "an unplugged device is not in the list of present tokens");
    r.f->C_GetSlotList(CK_FALSE, nullptr, &n);
    check(n == 2, "but its slot is still known");
    CK_SLOT_INFO si2;
    r.f->C_GetSlotInfo(id, &si2);
    check(!(si2.flags & CKF_TOKEN_PRESENT), "the slot says that no token is present");
    CK_TOKEN_INFO ti;
    check_rv(r.f->C_GetTokenInfo(id, &ti), CKR_TOKEN_NOT_PRESENT, "token info of an unplugged device");
    CK_SESSION_HANDLE x = 0;
    check_rv(r.f->C_OpenSession(id, CKF_SERIAL_SESSION, nullptr, nullptr, &x), CKR_TOKEN_NOT_PRESENT,
             "a session on an unplugged device");
    check_rv(r.f->C_GenerateRandom(h, buf, sizeof buf), CKR_DEVICE_REMOVED, "the old session is still lost");
    check_rv(r.f->C_CloseSession(h), CKR_OK, "a lost session can be closed");

    /* plugged in again: the same slot, new sessions work */
    u.plugged = true;
    r.f->C_GetSlotList(CK_TRUE, nullptr, &n);
    check(n == 2, "plugged in again");
    check(r.slot_of(u) == id, "it has the same slot number");
    CK_SESSION_HANDLE again = r.open(id);
    check(again != 0, "a new session opens");
    check_rv(r.f->C_GetSessionInfo(again, &si), CKR_OK, "the new session works");
    check(si.state == CKS_RO_PUBLIC_SESSION, "and starts logged out");
    check_rv(r.login(again, kUser), CKR_OK, "login again");
    check_rv(r.f->C_GenerateRandom(again, buf, sizeof buf), CKR_OK, "random data again");
    r.f->C_CloseSession(again);
    r.f->C_CloseSession(h2);
}

static void test_refused_hello() {
    /* a device that refuses the HELLO with a plain status (27, an unsupported version) */
    Rig q(1);
    q.world.units[0]->fake.hello_status = 27;
    CK_SESSION_HANDLE s = 0;
    check_rv(q.f->C_OpenSession(q.slot_of(*q.world.units[0]), CKF_SERIAL_SESSION, nullptr, nullptr, &s),
             CKR_DEVICE_ERROR, "a device that refuses the HELLO");
}

static void test_slot_events() {
    Rig r(2);
    Unit &u = *r.world.units[0];
    const CK_SLOT_ID id = r.slot_of(u);
    CK_SLOT_ID slot = 0;
    check_rv(r.f->C_WaitForSlotEvent(CKF_DONT_BLOCK, &slot, nullptr), CKR_NO_EVENT, "no event when nothing changed");
    check_rv(r.f->C_WaitForSlotEvent(CKF_DONT_BLOCK, nullptr, nullptr), CKR_ARGUMENTS_BAD, "no place for the slot");
    check_rv(r.f->C_WaitForSlotEvent(CKF_DONT_BLOCK, &slot, &slot), CKR_ARGUMENTS_BAD, "pReserved must be NULL");

    u.plugged = false;
    check_rv(r.f->C_WaitForSlotEvent(CKF_DONT_BLOCK, &slot, nullptr), CKR_OK, "an event after the device is unplugged");
    check(slot == id, "it names the slot");
    check_rv(r.f->C_WaitForSlotEvent(CKF_DONT_BLOCK, &slot, nullptr), CKR_NO_EVENT, "and it is reported once");

    /* a blocking wait ends when the device is plugged in, about half a second after */
    std::atomic<CK_RV> rv{0xFFFF};
    std::atomic<CK_SLOT_ID> got{0};
    std::thread waiter([&] {
        CK_SLOT_ID s = 0;
        rv = r.f->C_WaitForSlotEvent(0, &s, nullptr);
        got = s;
    });
    wait_ms(300);
    check(rv == 0xFFFF, "the blocking wait is still waiting");
    const auto t0 = std::chrono::steady_clock::now();
    u.plugged = true;
    waiter.join();
    const auto ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    check(rv == CKR_OK && got == id, "the blocking wait reports the device that came back");
    check(ms < 2500, "within about a second");

    /* C_Finalize ends a wait */
    std::atomic<CK_RV> rv2{0xFFFF};
    std::thread waiter2([&] {
        CK_SLOT_ID s = 0;
        rv2 = r.f->C_WaitForSlotEvent(0, &s, nullptr);
    });
    wait_ms(300);
    check_rv(r.f->C_Finalize(nullptr), CKR_OK, "C_Finalize while a thread waits");
    r.started = false;
    waiter2.join();
    check(rv2 == CKR_CRYPTOKI_NOT_INITIALIZED, "the waiting thread was woken");
}

static void test_threads() {
    Rig r(2);
    const CK_SLOT_ID id1 = r.slot_of(*r.world.units[0]);
    const CK_SLOT_ID id2 = r.slot_of(*r.world.units[1]);
    std::atomic<int> failures{0};
    std::atomic<bool> stop{false};
    std::vector<std::thread> threads;
    for (int t = 0; t < 6; t++) {
        const CK_SLOT_ID id = t % 3 == 2 ? id2 : id1; /* four threads share a token, two use the other */
        threads.emplace_back([&, id] {
            CK_SESSION_HANDLE h = 0;
            if (r.f->C_OpenSession(id, CKF_SERIAL_SESSION, nullptr, nullptr, &h) != CKR_OK) {
                failures++;
                return;
            }
            for (int i = 0; i < 15; i++) {
                uint8_t buf[200];
                if (r.f->C_GenerateRandom(h, buf, sizeof buf) != CKR_OK) {
                    failures++;
                }
                CK_SESSION_INFO si;
                if (r.f->C_GetSessionInfo(h, &si) != CKR_OK) {
                    failures++;
                }
            }
            if (r.f->C_CloseSession(h) != CKR_OK) {
                failures++;
            }
        });
    }
    std::thread scanner([&] {
        while (!stop) {
            CK_ULONG n = 0;
            if (r.f->C_GetSlotList(CK_TRUE, nullptr, &n) != CKR_OK || n != 2) {
                failures++;
            }
            wait_ms(5);
        }
    });
    for (std::thread &t : threads) {
        t.join();
    }
    stop = true;
    scanner.join();
    check(failures == 0, "six threads on two tokens and a scanning thread, no failure");
    check(r.world.units[0]->open_now == 0 && r.world.units[1]->open_now == 0, "all ports are closed afterwards");
}

#ifndef _WIN32
static void test_fork() {
    Rig r(1);
    const CK_SLOT_ID id = r.slot_of(*r.world.units[0]);
    CK_SESSION_HANDLE h = r.open(id);
    r.login(h, kUser);
    const pid_t pid = fork();
    if (pid == 0) {
        /* the child must not use the session of the parent */
        CK_ULONG n = 0;
        const CK_RV a = r.f->C_GetSlotList(CK_TRUE, nullptr, &n);
        uint8_t buf[8];
        const CK_RV b = r.f->C_GenerateRandom(h, buf, sizeof buf);
        _exit(a == CKR_CRYPTOKI_NOT_INITIALIZED && b == CKR_CRYPTOKI_NOT_INITIALIZED ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "in a forked child every call says that the module is not initialised");
    uint8_t buf[8];
    check_rv(r.f->C_GenerateRandom(h, buf, sizeof buf), CKR_OK, "the parent is not affected");
    CK_SESSION_INFO si;
    r.f->C_GetSessionInfo(h, &si);
    check(si.state == CKS_RO_USER_FUNCTIONS, "and is still logged in");
    r.f->C_CloseSession(h);
}
#endif

int main() {
    test_interfaces_and_lists();
    test_initialize();
    test_slots_and_tokens();
    test_newer_model();
    test_token_flags_by_state();
    test_mechanisms();
    test_sessions();
    test_login();
    test_login_blocking_and_states();
    test_random();
    test_refusals();
    test_unplug_and_replug();
    test_refused_hello();
    test_slot_events();
    test_threads();
#ifndef _WIN32
    test_fork();
#endif
    return summary("pkcs11");
}
