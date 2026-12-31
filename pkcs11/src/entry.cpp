/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/* The PKCS#11 functions. The functions of the namespace impl that start with C_ are the ones the module implements.
 * They are put into the function lists together with the answers for everything else (function_names.inc). Only
 * C_GetFunctionList, C_GetInterfaceList and C_GetInterface are exported by the shared library. */

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>

#ifndef _WIN32
#include <unistd.h>
#else
#include <process.h>
#endif

#include "branding.h"
#include "module.h"
#include "testing.h"
#include "tectrosigner/version.h"

#if defined(_WIN32)
#define TS_EXPORT
#else
#define TS_EXPORT __attribute__((visibility("default")))
#endif

namespace tectrosigner {
namespace pkcs11 {
namespace {

std::mutex g_mutex;
std::shared_ptr<Module> g_module;
long g_pid = 0;

bool g_hook = false;
std::unique_ptr<DeviceProvider> g_hook_provider;
Config g_hook_config;

long current_pid() {
#ifdef _WIN32
    return static_cast<long>(_getpid());
#else
    return static_cast<long>(getpid());
#endif
}

/* The module, or the reason there is none. In a forked child the module of the parent is dropped without touching its
 * port (a session with the device cannot be shared between two processes), and the child has to call C_Initialize. */
std::shared_ptr<Module> module_or(CK_RV &why) {
    std::lock_guard<std::mutex> lock(g_mutex);
    if (g_module && g_pid != current_pid()) {
        g_module->abandon();
        g_module.reset();
    }
    if (!g_module) {
        why = CKR_CRYPTOKI_NOT_INITIALIZED;
        return nullptr;
    }
    return g_module;
}

template <class F>
CK_RV guarded(F &&f) {
    try {
        return f();
    } catch (const std::bad_alloc &) {
        return CKR_HOST_MEMORY;
    } catch (...) {
        return CKR_GENERAL_ERROR;
    }
}

/* What a function that the module does not implement answers. Before C_Initialize it answers as the others do. */
CK_RV refuse(CK_RV answer) {
    CK_RV why = CKR_OK;
    return module_or(why) ? answer : why;
}

template <class F>
struct StubFor;

template <class R, class... A>
struct StubFor<R (*)(A...)> {
    template <CK_RV answer>
    static R fn(A...) {
        return refuse(answer);
    }
};

void put_version(CK_VERSION &v, CK_BYTE major, CK_BYTE minor) {
    v.major = major;
    v.minor = minor;
}

}  // namespace

namespace testing {
void install(std::unique_ptr<DeviceProvider> provider, Config config) {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_hook = true;
    g_hook_provider = std::move(provider);
    g_hook_config = std::move(config);
}

void clear() {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_hook = false;
    g_hook_provider.reset();
    g_hook_config = Config();
}
}  // namespace testing

/* ---- the implemented functions ---- */

namespace impl {

CK_RV C_Initialize(CK_VOID_PTR pInitArgs) {
    return guarded([&]() -> CK_RV {
        if (pInitArgs) {
            const CK_C_INITIALIZE_ARGS *a = static_cast<const CK_C_INITIALIZE_ARGS *>(pInitArgs);
            if (a->pReserved) {
                return CKR_ARGUMENTS_BAD;
            }
            const int given = (a->CreateMutex != nullptr) + (a->DestroyMutex != nullptr) + (a->LockMutex != nullptr) +
                              (a->UnlockMutex != nullptr);
            if (given != 0 && given != 4) {
                return CKR_ARGUMENTS_BAD;
            }
            /* The module uses its own locks, so the flags and the functions of the application need no answer. */
        }
        std::unique_ptr<DeviceProvider> provider;
        Config config;
        {
            std::lock_guard<std::mutex> lock(g_mutex);
            if (g_module && g_pid != current_pid()) {
                g_module->abandon();
                g_module.reset();
            }
            if (g_module) {
                return CKR_CRYPTOKI_ALREADY_INITIALIZED;
            }
            if (g_hook) {
                provider = std::move(g_hook_provider);
                config = std::move(g_hook_config);
                g_hook = false;
            }
        }
        if (!provider) {
            config = Config::load_default();
            provider = make_system_provider(config.ports);
        }
        std::shared_ptr<Module> module = std::make_shared<Module>(std::move(provider), std::move(config));
        std::lock_guard<std::mutex> lock(g_mutex);
        if (g_module) {
            return CKR_CRYPTOKI_ALREADY_INITIALIZED;
        }
        g_module = module;
        g_pid = current_pid();
        return CKR_OK;
    });
}

CK_RV C_Finalize(CK_VOID_PTR pReserved) {
    return guarded([&]() -> CK_RV {
        if (pReserved) {
            return CKR_ARGUMENTS_BAD;
        }
        std::shared_ptr<Module> module;
        {
            std::lock_guard<std::mutex> lock(g_mutex);
            if (!g_module) {
                return CKR_CRYPTOKI_NOT_INITIALIZED;
            }
            module = std::move(g_module);
            g_module.reset();
            if (g_pid != current_pid()) {
                module->abandon();
            }
        }
        module->shutdown();
        return CKR_OK;
    });
}

CK_RV C_GetInfo(CK_INFO_PTR pInfo) {
    return guarded([&]() -> CK_RV {
        CK_RV why = CKR_OK;
        if (!module_or(why)) {
            return why;
        }
        if (!pInfo) {
            return CKR_ARGUMENTS_BAD;
        }
        std::memset(pInfo, 0, sizeof *pInfo);
        put_version(pInfo->cryptokiVersion, 3, 2);
        std::memset(pInfo->manufacturerID, ' ', sizeof pInfo->manufacturerID);
        std::memcpy(pInfo->manufacturerID, branding::kManufacturer,
                    std::min(sizeof pInfo->manufacturerID, std::strlen(branding::kManufacturer)));
        std::memset(pInfo->libraryDescription, ' ', sizeof pInfo->libraryDescription);
        const std::string description = branding::library_description();
        std::memcpy(pInfo->libraryDescription, description.data(),
                    std::min(sizeof pInfo->libraryDescription, description.size()));
        unsigned major = 0, minor = 0;
        std::sscanf(tectrosigner::version(), "%u.%u", &major, &minor);
        put_version(pInfo->libraryVersion, static_cast<CK_BYTE>(major), static_cast<CK_BYTE>(minor));
        return CKR_OK;
    });
}

#define TS_WITH_MODULE(call)                        \
    return guarded([&]() -> CK_RV {                 \
        CK_RV why = CKR_OK;                         \
        std::shared_ptr<Module> m = module_or(why); \
        if (!m)                                     \
            return why;                             \
        return m->call;                             \
    })

CK_RV C_GetSlotList(CK_BBOOL tokenPresent, CK_SLOT_ID_PTR pSlotList, CK_ULONG_PTR pulCount) {
    TS_WITH_MODULE(get_slot_list(tokenPresent, pSlotList, pulCount));
}

CK_RV C_GetSlotInfo(CK_SLOT_ID slotID, CK_SLOT_INFO_PTR pInfo) {
    TS_WITH_MODULE(get_slot_info(slotID, pInfo));
}

CK_RV C_GetTokenInfo(CK_SLOT_ID slotID, CK_TOKEN_INFO_PTR pInfo) {
    TS_WITH_MODULE(get_token_info(slotID, pInfo));
}

CK_RV C_GetMechanismList(CK_SLOT_ID slotID, CK_MECHANISM_TYPE_PTR pMechanismList, CK_ULONG_PTR pulCount) {
    TS_WITH_MODULE(get_mechanism_list(slotID, pMechanismList, pulCount));
}

CK_RV C_GetMechanismInfo(CK_SLOT_ID slotID, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR pInfo) {
    TS_WITH_MODULE(get_mechanism_info(slotID, type, pInfo));
}

CK_RV C_WaitForSlotEvent(CK_FLAGS flags, CK_SLOT_ID_PTR pSlot, CK_VOID_PTR pReserved) {
    if (pReserved) {
        return CKR_ARGUMENTS_BAD;
    }
    TS_WITH_MODULE(wait_for_slot_event(flags, pSlot));
}

CK_RV C_OpenSession(CK_SLOT_ID slotID, CK_FLAGS flags, CK_VOID_PTR, CK_NOTIFY, CK_SESSION_HANDLE_PTR phSession) {
    TS_WITH_MODULE(open_session(slotID, flags, phSession));
}

CK_RV C_CloseSession(CK_SESSION_HANDLE hSession) {
    TS_WITH_MODULE(close_session(hSession));
}

CK_RV C_CloseAllSessions(CK_SLOT_ID slotID) {
    TS_WITH_MODULE(close_all_sessions(slotID));
}

CK_RV C_GetSessionInfo(CK_SESSION_HANDLE hSession, CK_SESSION_INFO_PTR pInfo) {
    TS_WITH_MODULE(get_session_info(hSession, pInfo));
}

CK_RV C_SessionCancel(CK_SESSION_HANDLE hSession, CK_FLAGS flags) {
    TS_WITH_MODULE(session_cancel(hSession, flags));
}

CK_RV C_Login(CK_SESSION_HANDLE hSession, CK_USER_TYPE userType, CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen) {
    TS_WITH_MODULE(login(hSession, userType, pPin, ulPinLen));
}

CK_RV C_Logout(CK_SESSION_HANDLE hSession) {
    TS_WITH_MODULE(logout(hSession));
}

CK_RV C_FindObjectsInit(CK_SESSION_HANDLE hSession, CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount) {
    TS_WITH_MODULE(find_objects_init(hSession, pTemplate, ulCount));
}

CK_RV C_FindObjects(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE_PTR phObject, CK_ULONG ulMaxObjectCount,
                    CK_ULONG_PTR pulObjectCount) {
    TS_WITH_MODULE(find_objects(hSession, phObject, ulMaxObjectCount, pulObjectCount));
}

CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE hSession) {
    TS_WITH_MODULE(find_objects_final(hSession));
}

CK_RV C_GetAttributeValue(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject, CK_ATTRIBUTE_PTR pTemplate,
                          CK_ULONG ulCount) {
    TS_WITH_MODULE(get_attribute_value(hSession, hObject, pTemplate, ulCount));
}

CK_RV C_GetObjectSize(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject, CK_ULONG_PTR pulSize) {
    TS_WITH_MODULE(get_object_size(hSession, hObject, pulSize));
}

CK_RV C_SignInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey) {
    TS_WITH_MODULE(sign_init(hSession, pMechanism, hKey));
}

CK_RV C_Sign(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData, CK_ULONG ulDataLen, CK_BYTE_PTR pSignature,
             CK_ULONG_PTR pulSignatureLen) {
    TS_WITH_MODULE(sign(hSession, pData, ulDataLen, pSignature, pulSignatureLen));
}

CK_RV C_SignUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart, CK_ULONG ulPartLen) {
    TS_WITH_MODULE(sign_update(hSession, pPart, ulPartLen));
}

CK_RV C_SignFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pSignature, CK_ULONG_PTR pulSignatureLen) {
    TS_WITH_MODULE(sign_final(hSession, pSignature, pulSignatureLen));
}

CK_RV C_VerifyUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart, CK_ULONG ulPartLen) {
    TS_WITH_MODULE(verify_update(hSession, pPart, ulPartLen));
}

CK_RV C_VerifyFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pSignature, CK_ULONG ulSignatureLen) {
    TS_WITH_MODULE(verify_final(hSession, pSignature, ulSignatureLen));
}

CK_RV C_VerifyInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey) {
    TS_WITH_MODULE(verify_init(hSession, pMechanism, hKey));
}

CK_RV C_Verify(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData, CK_ULONG ulDataLen, CK_BYTE_PTR pSignature,
               CK_ULONG ulSignatureLen) {
    TS_WITH_MODULE(verify(hSession, pData, ulDataLen, pSignature, ulSignatureLen));
}

CK_RV C_VerifySignatureInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey,
                            CK_BYTE_PTR pSignature, CK_ULONG ulSignatureLen) {
    TS_WITH_MODULE(verify_signature_init(hSession, pMechanism, hKey, pSignature, ulSignatureLen));
}

CK_RV C_VerifySignature(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData, CK_ULONG ulDataLen) {
    TS_WITH_MODULE(verify_signature(hSession, pData, ulDataLen));
}

CK_RV C_VerifySignatureUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart, CK_ULONG ulPartLen) {
    TS_WITH_MODULE(verify_signature_update(hSession, pPart, ulPartLen));
}

CK_RV C_VerifySignatureFinal(CK_SESSION_HANDLE hSession) {
    TS_WITH_MODULE(verify_signature_final(hSession));
}

CK_RV C_GenerateRandom(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pRandomData, CK_ULONG ulRandomLen) {
    TS_WITH_MODULE(generate_random(hSession, pRandomData, ulRandomLen));
}

}  // namespace impl

}  // namespace pkcs11
}  // namespace tectrosigner

extern "C" {
TS_EXPORT CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList);
TS_EXPORT CK_RV C_GetInterfaceList(CK_INTERFACE_PTR pInterfaceList, CK_ULONG_PTR pulCount);
TS_EXPORT CK_RV C_GetInterface(CK_UTF8CHAR_PTR pInterfaceName, CK_VERSION_PTR pVersion,
                               CK_INTERFACE_PTR_PTR ppInterface, CK_FLAGS flags);
}

namespace tectrosigner {
namespace pkcs11 {
namespace {

/* The function lists are filled from function_names.inc, which has one line for each function of the standard:
 * TS_BASE, TS_V30 or TS_V32 (the version of the standard that added it) and what the module does with it. TS_IMPL is a
 * function of this module and TS_EXPORTED one of the three exported functions. The other kinds are stubs that answer
 * with one fixed result, the one that their name says. */
#define TS_IMPL(l, n) (l).n = impl::n;
#define TS_EXPORTED(l, n) (l).n = ::n;
#define TS_NOT_SUPPORTED(l, n) (l).n = StubFor<decltype((l).n)>::template fn<CKR_FUNCTION_NOT_SUPPORTED>;
#define TS_WRITE_PROTECTED(l, n) (l).n = StubFor<decltype((l).n)>::template fn<CKR_TOKEN_WRITE_PROTECTED>;
#define TS_RANDOM_INPUT(l, n) (l).n = StubFor<decltype((l).n)>::template fn<CKR_RANDOM_SEED_NOT_SUPPORTED>;
#define TS_NOT_PARALLEL(l, n) (l).n = StubFor<decltype((l).n)>::template fn<CKR_FUNCTION_NOT_PARALLEL>;

template <class L>
void fill_240(L &l) {
#define TS_BASE(kind, name) TS_##kind(l, name)
#define TS_V30(kind, name)
#define TS_V32(kind, name)
#include "function_names.inc"
#undef TS_BASE
#undef TS_V30
#undef TS_V32
}

template <class L>
void fill_300(L &l) {
#define TS_BASE(kind, name) TS_##kind(l, name)
#define TS_V30(kind, name) TS_##kind(l, name)
#define TS_V32(kind, name)
#include "function_names.inc"
#undef TS_BASE
#undef TS_V30
#undef TS_V32
}

template <class L>
void fill_320(L &l) {
#define TS_BASE(kind, name) TS_##kind(l, name)
#define TS_V30(kind, name) TS_##kind(l, name)
#define TS_V32(kind, name) TS_##kind(l, name)
#include "function_names.inc"
#undef TS_BASE
#undef TS_V30
#undef TS_V32
}

struct Lists {
    CK_FUNCTION_LIST v240;
    CK_FUNCTION_LIST_3_0 v300;
    CK_FUNCTION_LIST_3_2 v320;
    CK_INTERFACE interfaces[3];

    Lists() {
        std::memset(&v240, 0, sizeof v240);
        std::memset(&v300, 0, sizeof v300);
        std::memset(&v320, 0, sizeof v320);
        put_version(v240.version, 2, 40);
        put_version(v300.version, 3, 0);
        put_version(v320.version, 3, 2);
        fill_240(v240);
        fill_300(v300);
        fill_320(v320);
        static char name[] = "PKCS 11";
        /* The interface flag CKF_INTERFACE_FORK_SAFE is not set. A forked process cannot share the session with the device,
     * so a child has to call C_Initialize again. */
        interfaces[0] = CK_INTERFACE{name, &v320, 0};
        interfaces[1] = CK_INTERFACE{name, &v300, 0};
        interfaces[2] = CK_INTERFACE{name, &v240, 0};
    }
};

Lists &lists() {
    static Lists l;
    return l;
}

}  // namespace
}  // namespace pkcs11
}  // namespace tectrosigner

extern "C" {

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList) {
    if (!ppFunctionList) {
        return CKR_ARGUMENTS_BAD;
    }
    *ppFunctionList = &tectrosigner::pkcs11::lists().v240;
    return CKR_OK;
}

CK_RV C_GetInterfaceList(CK_INTERFACE_PTR pInterfaceList, CK_ULONG_PTR pulCount) {
    if (!pulCount) {
        return CKR_ARGUMENTS_BAD;
    }
    tectrosigner::pkcs11::Lists &l = tectrosigner::pkcs11::lists();
    if (!pInterfaceList) {
        *pulCount = 3;
        return CKR_OK;
    }
    if (*pulCount < 3) {
        *pulCount = 3;
        return CKR_BUFFER_TOO_SMALL;
    }
    for (int i = 0; i < 3; i++) {
        pInterfaceList[i] = l.interfaces[i];
    }
    *pulCount = 3;
    return CKR_OK;
}

CK_RV C_GetInterface(CK_UTF8CHAR_PTR pInterfaceName, CK_VERSION_PTR pVersion, CK_INTERFACE_PTR_PTR ppInterface,
                     CK_FLAGS flags) {
    if (!ppInterface) {
        return CKR_ARGUMENTS_BAD;
    }
    *ppInterface = nullptr;
    tectrosigner::pkcs11::Lists &l = tectrosigner::pkcs11::lists();
    if (pInterfaceName && std::strcmp(reinterpret_cast<const char *>(pInterfaceName), "PKCS 11") != 0) {
        return CKR_FUNCTION_FAILED;
    }
    for (int i = 0; i < 3; i++) {
        const CK_VERSION *v = static_cast<const CK_VERSION *>(l.interfaces[i].pFunctionList);
        if (pVersion && (v->major != pVersion->major || v->minor != pVersion->minor)) {
            continue;
        }
        if ((l.interfaces[i].flags & flags) != flags) {
            continue;
        }
        *ppInterface = &l.interfaces[i];
        return CKR_OK;
    }
    return CKR_FUNCTION_FAILED;
}

}  // extern "C"
