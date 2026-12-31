/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/* Loads the real shared library of the module like an application does (dlopen or LoadLibrary) and looks at what it
 * exports and what its function lists say. It needs no device. No key files are configured, so the module must show
 * no slots even if a device is plugged in. */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#include "branding.h"
#include "pkcs11/pkcs11.h"
#include "support.h"

using namespace tstest;

#ifndef TS_PKCS11_MODULE
#error "TS_PKCS11_MODULE must name the module file"
#endif

#ifdef _WIN32
static void *open_module(const char *path) {
    return reinterpret_cast<void *>(LoadLibraryA(path));
}

static void *symbol(void *m, const char *name) {
    return reinterpret_cast<void *>(GetProcAddress(reinterpret_cast<HMODULE>(m), name));
}
#else
static void *open_module(const char *path) {
    return dlopen(path, RTLD_NOW | RTLD_LOCAL);
}

static void *symbol(void *m, const char *name) {
    return dlsym(m, name);
}
#endif

int main(int argc, char **argv) {
    /* a configuration that names nothing, so the test does not depend on the machine */
#ifdef _WIN32
    _putenv_s(tectrosigner::pkcs11::branding::kEnvConfigFile, "");
    _putenv_s(tectrosigner::pkcs11::branding::kEnvKeys, "");
#else
    setenv(tectrosigner::pkcs11::branding::kEnvConfigFile, "/nonexistent/pkcs11.conf", 1);
    unsetenv(tectrosigner::pkcs11::branding::kEnvKeys);
#endif

    /* the module that was built next to this test, or the file that is named on the command line */
    void *m = open_module(argc > 1 ? argv[1] : TS_PKCS11_MODULE);
    check(m != nullptr, "the module loads");
    if (!m) {
        std::printf("FAIL pkcs11 module load\n");
        return 1;
    }

    /* the three exported functions are there, nothing else of the PKCS#11 interface is */
    check(symbol(m, "C_GetFunctionList") != nullptr, "C_GetFunctionList is exported");
    check(symbol(m, "C_GetInterfaceList") != nullptr, "C_GetInterfaceList is exported");
    check(symbol(m, "C_GetInterface") != nullptr, "C_GetInterface is exported");
    check(symbol(m, "C_Initialize") == nullptr, "C_Initialize is not exported, applications use the function list");
    check(symbol(m, "C_Sign") == nullptr, "C_Sign is not exported");
#ifdef TS_PKCS11_STATIC_OPENSSL
    /* OpenSSL is inside the module. With a shared OpenSSL these names would be found in that library. */
    check(symbol(m, "EVP_PKEY_new") == nullptr && symbol(m, "SHA256") == nullptr &&
                  symbol(m, "OPENSSL_init_ssl") == nullptr,
          "no OpenSSL symbol is exported");
#endif
    check(symbol(m, "version") == nullptr, "no other symbol of the library is exported");

    typedef CK_RV (*GetFunctionList)(CK_FUNCTION_LIST_PTR_PTR);
    typedef CK_RV (*GetInterface)(CK_UTF8CHAR_PTR, CK_VERSION_PTR, CK_INTERFACE_PTR_PTR, CK_FLAGS);
    GetFunctionList gfl = reinterpret_cast<GetFunctionList>(symbol(m, "C_GetFunctionList"));
    GetInterface gi = reinterpret_cast<GetInterface>(symbol(m, "C_GetInterface"));
    CK_FUNCTION_LIST_PTR l = nullptr;
    check(gfl && gfl(&l) == CKR_OK && l, "the function list");
    CK_INTERFACE_PTR iface = nullptr;
    check(gi && gi(nullptr, nullptr, &iface, 0) == CKR_OK && iface, "the default interface");
    CK_FUNCTION_LIST_3_2 *l32 = iface ? static_cast<CK_FUNCTION_LIST_3_2 *>(iface->pFunctionList) : nullptr;
    check(l32 && l32->version.major == 3 && l32->version.minor == 2, "it is the 3.2 list");

    if (l && l32) {
        check(l->C_Initialize(nullptr) == CKR_OK, "C_Initialize");
        CK_INFO info;
        check(l->C_GetInfo(&info) == CKR_OK && info.cryptokiVersion.major == 3 && info.cryptokiVersion.minor == 2,
              "C_GetInfo says 3.2");
        CK_ULONG n = 99;
        check(l32->C_GetSlotList(CK_FALSE, nullptr, &n) == CKR_OK && n == 0, "without key files there are no slots");
        check(l->C_Finalize(nullptr) == CKR_OK, "C_Finalize");
    }
    return summary("pkcs11 module load");
}
