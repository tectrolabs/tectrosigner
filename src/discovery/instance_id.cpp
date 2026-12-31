/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include <cctype>
#include <cstdio>
#include <string>

#include "discovery/discovery_internals.h"

namespace tectrosigner {

UsbInstanceId parse_windows_instance_id(const std::string &id) {
    UsbInstanceId r;
    std::string up;
    for (char c : id) {
        up += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }

    if (up.compare(0, 4, "USB\\") != 0) {
        return r;
    }
    const size_t sep = up.find('\\', 4);
    if (sep == std::string::npos) {
        return r;
    }
    const std::string hw = up.substr(4, sep - 4); /* VID_3975&PID_0007 or VID_3975&PID_0007&MI_00 */

    char want[32];
    std::snprintf(want, sizeof want, "VID_%04X&PID_%04X", kUsbVendorId, kUsbProductId);
    const std::string w = want;
    if (hw.compare(0, w.size(), w) != 0) {
        return r;
    }
    const std::string rest = hw.substr(w.size());
    if (!rest.empty() && rest.compare(0, 4, "&MI_") != 0) {
        return r; /* another product that starts alike */
    }
    r.ours = true;
    r.is_interface = !rest.empty();
    if (r.is_interface) {
        return r;
    }

    const std::string last = id.substr(sep + 1);
    if (last.empty() || last.find('&') != std::string::npos) {
        return r;
    }
    for (char c : last) {
        r.serial += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return r;
}

bool parse_windows_revision(const std::string &hardware_id, unsigned &bcd_device) {
    std::string up;
    for (char c : hardware_id) {
        up += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    char want[40];
    std::snprintf(want, sizeof want, "USB\\VID_%04X&PID_%04X&REV_", kUsbVendorId, kUsbProductId);
    const std::string w = want;
    if (up.compare(0, w.size(), w) != 0 || up.size() != w.size() + 4) {
        return false;
    }
    unsigned value = 0;
    for (size_t i = w.size(); i < up.size(); i++) {
        const char c = up[i];
        if (!std::isxdigit(static_cast<unsigned char>(c))) {
            return false;
        }
        value = value * 16 + static_cast<unsigned>(c <= '9' ? c - '0' : c - 'A' + 10);
    }
    bcd_device = value;
    return true;
}

}  // namespace tectrosigner
