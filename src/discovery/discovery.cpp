/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "core/text_escape.h"
#include "discovery/discovery_internals.h"

#include <cctype>
#include <chrono>
#include <cstdio>
#include <string>
#include <thread>

namespace tectrosigner {

#if defined(__APPLE__)
namespace detail {
std::vector<UsbDevice> macos_list_devices();
}
#elif defined(_WIN32)
namespace detail {
std::vector<UsbDevice> windows_list_devices();
}
#elif defined(__FreeBSD__)
namespace detail {
std::vector<UsbDevice> freebsd_list_devices();
}
#endif

namespace {

/* A byte of two BCD digits, 0x10 is 10. False when a digit is above 9. */
bool bcd_byte(unsigned byte, uint8_t &out) {
    const unsigned high = (byte >> 4) & 0xF, low = byte & 0xF;
    if (high > 9 || low > 9) {
        return false;
    }
    out = static_cast<uint8_t>(high * 10 + low);
    return true;
}

}  // namespace

void apply_firmware_version(UsbDevice &device, unsigned bcd_device) {
    device.firmware_known = false;
    device.firmware_major = device.firmware_minor = 0;
    device.product.clear();
    if (!bcd_byte(bcd_device >> 8, device.firmware_major) || !bcd_byte(bcd_device, device.firmware_minor)) {
        return;
    }
    device.firmware_known = true;
    const char *name = product_name(device.firmware_major);
    device.product = name ? name : "";
}

bool lookup_supported() {
#if defined(__APPLE__) || defined(__linux__) || defined(__FreeBSD__) || defined(_WIN32)
    return true;
#else
    return false;
#endif
}

std::vector<UsbDevice> list_devices() {
#if defined(__APPLE__)
    return detail::macos_list_devices();
#elif defined(_WIN32)
    return detail::windows_list_devices();
#elif defined(__linux__)
    return list_devices_sysfs("/sys/class/tty");
#elif defined(__FreeBSD__)
    return detail::freebsd_list_devices();
#else
    return {};
#endif
}

namespace {

bool same_serial(const std::string &a, const std::string &b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); i++) {
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::string id_text() {
    char b[64];
    std::snprintf(b, sizeof b, "vendor 0x%04x, product 0x%04x", kUsbVendorId, kUsbProductId);
    return b;
}

}  // namespace

FindResult find_port_in(const std::function<std::vector<UsbDevice>()> &lister, const std::string &serial, int wait_ms,
                        int poll_ms) {
    using Clock = std::chrono::steady_clock;
    const auto end = Clock::now() + std::chrono::milliseconds(wait_ms);
    FindResult r;
    std::vector<UsbDevice> all;
    size_t hits = 0;
    std::string port;

    for (;;) {
        all = lister();
        hits = 0;
        port.clear();
        for (const UsbDevice &d : all) {
            if (same_serial(d.serial, serial)) {
                hits++;
                port = d.port;
            }
        }
        for (const UsbDevice &d : all) {
            if (hits == 1 && same_serial(d.serial, serial) && d.firmware_known && d.product.empty()) {
                r.kind = FindResult::UnknownModel;
                r.message = "this TectroSigner model (firmware " + std::to_string(d.firmware_major) + "." +
                            std::to_string(d.firmware_minor) + ") needs a newer version of tsigner";
                return r;
            }
        }
        if (hits > 1) {
            r.kind = FindResult::Ambiguous;
            r.message = "more than one device with serial " + escape_control(serial) + ", give the port explicitly";
            return r;
        }
        if (hits == 1 && !port.empty()) {
            r.kind = FindResult::Found;
            r.port = port;
            return r;
        }
        if (hits == 0 || Clock::now() > end) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(poll_ms)); /* the serial driver is not attached yet */
    }

    if (hits == 1) {
        r.kind = FindResult::NoPort;
        r.message = "the device with serial " + escape_control(serial) +
                    " is there but has no serial port (is another program holding it?)";
    } else if (all.empty()) {
        r.kind = FindResult::NoDevice;
        r.message = "no TectroSigner PQ device (" + id_text() + ") found on USB";
    } else {
        r.kind = FindResult::WrongSerial;
        r.message = "no TectroSigner PQ device with serial " + escape_control(serial) + ". Found:\n";
        for (const UsbDevice &d : all) {
            /* the serial and the port come from the system, and may hold anything */
            r.message += "  serial " + escape_control(d.serial) + "  port " +
                         (d.port.empty() ? "(not attached yet)" : escape_control(d.port)) + "\n";
        }
        r.message +=
                "The serial of the device is the fingerprint of the key in its device key file, so this is probably the wrong device key file.";
    }
    return r;
}

FindResult find_port(const std::string &serial, int wait_ms) {
    if (!lookup_supported()) {
        FindResult r;
        r.kind = FindResult::Unsupported;
        r.message = "this system cannot look the device up, give the port explicitly";
        return r;
    }
    return find_port_in([] { return list_devices(); }, serial, wait_ms);
}

}  // namespace tectrosigner
