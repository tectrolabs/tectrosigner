/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "tectrosigner/status.h"

namespace tectrosigner {

const char *status_text(int s) {
    switch (s) {
        case 0:
            return "success";
        case 4:
            return "frequency test failure";
        case 5:
            return "RCT failure, noise source 1";
        case 6:
            return "RCT failure, noise source 2";
        case 7:
            return "APT failure, noise source 1";
        case 8:
            return "APT failure, noise source 2";
        case 10:
            return "startup frequency test failure";
        case 11:
            return "random source failure";
        case 22:
            return "invalid size";
        case 23:
            return "invalid type";
        case 24:
            return "invalid payload size";
        case 25:
            return "KEM error";
        case 27:
            return "unsupported protocol version";
        case 28:
            return "no session";
        case 29:
            return "unknown command";
        case 30:
            return "internal error";
        case 31:
            return "wrong secret";
        case 32:
            return "secret blocked";
        case 33:
            return "bad argument (a length outside 8 to 64, equal secrets, a slot above 31 or a bad label)";
        case 34:
            return "the device state does not allow this command";
        case 35:
            return "storage error";
        case 36:
            return "not logged in (the role is missing or has expired)";
        case 37:
            return "the slot is locked (unlock it first)";
        case 38:
            return "the slot is empty";
        case 39:
            return "the slot is in use (a key is there already)";
        case 40:
            return "the slot is damaged (delete it)";
        case 41:
            return "the power-up self-test failed: ML-DSA-87 (the device is locked until it is power cycled)";
        case 42:
            return "the power-up self-test failed: AES-256-GCM (the device is locked until it is power cycled)";
        case 43:
            return "the power-up self-test failed: SHA-256 (the device is locked until it is power cycled)";
        case 44:
            return "power-up self-test failed (internal check)";
        case 45:
            return "the power-up self-test failed: SHAKE-256 (the device is locked until it is power cycled)";
        case 46:
            return "the power-up self-test failed: ML-KEM-1024 (the device is locked until it is power cycled)";
        case 47:
            return "this unit is not set up for customer use. Contact TectroLabs.";
        default:
            return "unknown status";
    }
}

}  // namespace tectrosigner
