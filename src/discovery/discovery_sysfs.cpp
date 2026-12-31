/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include <dirent.h>

#include <cstdlib>
#include <fstream>
#include <string>

#include "discovery/discovery_internals.h"

namespace tectrosigner {
namespace {

/* The first line of a small file without its line end and trailing spaces. */
bool first_line(const std::string &path, std::string &out) {
    std::ifstream f(path);
    if (!f || !std::getline(f, out)) {
        return false;
    }
    while (!out.empty() && (out.back() == '\r' || out.back() == ' ')) {
        out.pop_back();
    }
    return true;
}

bool hex_value(const std::string &s, unsigned long &v) {
    if (s.empty()) {
        return false;
    }
    char *end = nullptr;
    v = std::strtoul(s.c_str(), &end, 16);
    return end && *end == 0;
}

}  // namespace

/* The serial ports (ttyACM*) of devices with the vendor and product ID of TectroSigner PQ. In sysfs, tty/ttyACM0/device
 * is the USB interface, and its parent directory is the USB device with the files idVendor, idProduct, bcdDevice and serial. */
std::vector<UsbDevice> list_devices_sysfs(const std::string &tty_root) {
    std::vector<UsbDevice> out;
    DIR *d = opendir(tty_root.c_str());
    if (!d) {
        return out;
    }
    while (struct dirent *e = readdir(d)) {
        const std::string name = e->d_name;
        if (name.compare(0, 6, "ttyACM") != 0 || name.size() > 40) {
            continue;
        }
        const std::string base = tty_root + "/" + name + "/device/../";
        std::string vid, pid;
        unsigned long v = 0, p = 0;
        if (!first_line(base + "idVendor", vid) || !first_line(base + "idProduct", pid)) {
            continue;
        }
        if (!hex_value(vid, v) || !hex_value(pid, p) || v != kUsbVendorId || p != kUsbProductId) {
            continue;
        }
        UsbDevice dev;
        first_line(base + "serial", dev.serial);
        std::string bcd;
        unsigned long b = 0;
        if (first_line(base + "bcdDevice", bcd) && hex_value(bcd, b)) {
            apply_firmware_version(dev, static_cast<unsigned>(b));
        }
        dev.port = "/dev/" + name;
        out.push_back(dev);
    }
    closedir(d);
    return out;
}

}  // namespace tectrosigner
