/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include <cerrno>
#include <cstdlib>
#include <string>
#include <vector>

#include "discovery/discovery_internals.h"

#ifdef __FreeBSD__
#include <sys/types.h>
#include <sys/sysctl.h>
#endif

namespace tectrosigner {

UsbPnpInfo parse_freebsd_pnpinfo(const std::string &s) {
    UsbPnpInfo info;
    long vendor = -1, product = -1;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && s[i] == ' ') {
            i++;
        }
        const size_t key_start = i;
        while (i < s.size() && s[i] != '=' && s[i] != ' ') {
            i++;
        }
        const std::string key = s.substr(key_start, i - key_start);
        if (i >= s.size() || s[i] != '=') {
            continue; /* a word without a value */
        }
        i++;
        std::string value;
        if (i < s.size() && s[i] == '"') { /* a quoted value may hold spaces */
            i++;
            const size_t end = s.find('"', i);
            value = s.substr(i, end == std::string::npos ? std::string::npos : end - i);
            i = end == std::string::npos ? s.size() : end + 1;
        } else {
            const size_t start = i;
            while (i < s.size() && s[i] != ' ') {
                i++;
            }
            value = s.substr(start, i - start);
        }
        if (key == "vendor" || key == "product") {
            char *end = nullptr;
            const long n = std::strtol(value.c_str(), &end, 0);
            if (!value.empty() && end && *end == 0) {
                (key == "vendor" ? vendor : product) = n;
            }
        } else if (key == "release") {
            char *end = nullptr;
            const unsigned long n = std::strtoul(value.c_str(), &end, 0);
            if (!value.empty() && end && *end == 0) {
                info.has_release = true;
                info.release = static_cast<unsigned>(n);
            }
        } else if (key == "sernum") {
            info.serial = value;
        }
    }
    info.ours = vendor == kUsbVendorId && product == kUsbProductId;
    if (!info.ours) {
        info.serial.clear();
        info.has_release = false;
    }
    return info;
}

std::vector<UsbDevice> list_devices_umodem(const SysctlReader &read) {
    std::vector<UsbDevice> out;
    for (int n = 0;; n++) {
        const std::string base = "dev.umodem." + std::to_string(n) + ".";
        std::string pnp;
        if (!read(base + "%pnpinfo", pnp)) {
            break; /* the first one that is missing ends the list */
        }
        const UsbPnpInfo info = parse_freebsd_pnpinfo(pnp);
        if (!info.ours) {
            continue;
        }
        UsbDevice d;
        d.serial = info.serial;
        if (info.has_release) {
            apply_firmware_version(d, info.release);
        }
        std::string tty;
        if (read(base + "ttyname", tty) && !tty.empty() && tty.find('/') == std::string::npos) {
            d.port = "/dev/cua" + tty;
        }
        out.push_back(d);
    }
    return out;
}

namespace detail {

#ifdef __FreeBSD__
/* The text value of a sysctl, without the end of the string. */
static bool read_sysctl_text(const std::string &name, std::string &value) {
    size_t len = 0;
    if (sysctlbyname(name.c_str(), nullptr, &len, nullptr, 0) != 0) {
        return false;
    }
    std::string buf(len + 1, '\0');
    len = buf.size();
    if (sysctlbyname(name.c_str(), &buf[0], &len, nullptr, 0) != 0) {
        return false;
    }
    value.assign(buf.c_str());
    return true;
}
#endif

std::vector<UsbDevice> freebsd_list_devices() {
#ifdef __FreeBSD__
    return list_devices_umodem(read_sysctl_text);
#else
    return {};
#endif
}

}  // namespace detail

}  // namespace tectrosigner
