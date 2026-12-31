/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/serial/IOSerialKeys.h>

#include <string>
#include <vector>

#include "discovery/discovery_internals.h"

namespace tectrosigner {
namespace detail {
namespace {

/* Owns a CoreFoundation object and releases it. */
class Cf {
public:
    explicit Cf(CFTypeRef p = nullptr) : p_(p) {}

    ~Cf() {
        if (p_) {
            CFRelease(p_);
        }
    }

    Cf(const Cf &) = delete;
    Cf &operator=(const Cf &) = delete;

    Cf(Cf &&o) noexcept : p_(o.p_) { o.p_ = nullptr; }

    Cf &operator=(Cf &&o) noexcept {
        if (this != &o) {
            if (p_) {
                CFRelease(p_);
            }
            p_ = o.p_;
            o.p_ = nullptr;
        }
        return *this;
    }

    CFTypeRef get() const { return p_; }

private:
    CFTypeRef p_;
};

bool to_int(CFTypeRef v, int &out) {
    return v && CFGetTypeID(v) == CFNumberGetTypeID() &&
           CFNumberGetValue(static_cast<CFNumberRef>(v), kCFNumberIntType, &out);
}

bool to_string(CFTypeRef v, std::string &out) {
    if (!v || CFGetTypeID(v) != CFStringGetTypeID()) {
        return false;
    }
    char buf[256];
    if (!CFStringGetCString(static_cast<CFStringRef>(v), buf, sizeof buf, kCFStringEncodingUTF8)) {
        return false;
    }
    out = buf;
    return true;
}

}  // namespace

/* macOS names a serial port after the USB location and not the serial number, so the device is found by its descriptor
 * (vendor ID, product ID and serial string) and the callout device is read from the registry below it. */
std::vector<UsbDevice> macos_list_devices() {
    std::vector<UsbDevice> out;
    io_iterator_t it = 0;
    if (IOServiceGetMatchingServices(
                MACH_PORT_NULL /* the default port, on every macOS version (kIOMainPortDefault needs macOS 12) */,
                IOServiceMatching("IOUSBHostDevice"), &it) != KERN_SUCCESS) {
        return out;
    }
    while (io_service_t svc = IOIteratorNext(it)) {
        Cf vid(IORegistryEntryCreateCFProperty(svc, CFSTR("idVendor"), kCFAllocatorDefault, 0));
        Cf pid(IORegistryEntryCreateCFProperty(svc, CFSTR("idProduct"), kCFAllocatorDefault, 0));
        int v = 0, p = 0;
        if (to_int(vid.get(), v) && to_int(pid.get(), p) && v == kUsbVendorId && p == kUsbProductId) {
            UsbDevice dev;
            Cf ser(IORegistryEntryCreateCFProperty(svc, CFSTR("kUSBSerialNumberString"), kCFAllocatorDefault, 0));
            if (!ser.get()) {
                ser = Cf(IORegistryEntryCreateCFProperty(svc, CFSTR("USB Serial Number"), kCFAllocatorDefault, 0));
            }
            to_string(ser.get(), dev.serial);
            Cf bcd(IORegistryEntryCreateCFProperty(svc, CFSTR("bcdDevice"), kCFAllocatorDefault, 0));
            int release = 0;
            if (to_int(bcd.get(), release)) {
                apply_firmware_version(dev, static_cast<unsigned>(release));
            }
            Cf call(IORegistryEntrySearchCFProperty(svc, kIOServicePlane, CFSTR(kIOCalloutDeviceKey),
                                                    kCFAllocatorDefault, kIORegistryIterateRecursively));
            to_string(call.get(), dev.port);
            out.push_back(dev);
        }
        IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    return out;
}

}  // namespace detail
}  // namespace tectrosigner
