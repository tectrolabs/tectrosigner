/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "provider.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <thread>

#ifndef _WIN32
#include <unistd.h>
#endif

#include "tectrosigner/serial_port.h"

namespace tectrosigner {
namespace pkcs11 {
namespace {

class SystemProvider : public DeviceProvider {
public:
    explicit SystemProvider(std::map<std::string, std::string> ports) : ports_(std::move(ports)) {}

    std::vector<UsbDevice> list_devices() override {
        std::vector<UsbDevice> devices;
        if (lookup_supported()) {
            devices = tectrosigner::list_devices();
        }
        for (UsbDevice &d : devices) {
            for (char &c : d.serial) {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
        }
        /* A port of the configuration replaces the port of the lookup, and is the only one where there is no lookup. */
        for (const auto &entry : ports_) {
#ifndef _WIN32
            if (access(entry.second.c_str(), F_OK) != 0) {
                continue;
            }
#endif
            auto it = std::find_if(devices.begin(), devices.end(),
                                   [&](const UsbDevice &d) { return d.serial == entry.first; });
            if (it != devices.end()) {
                it->port = entry.second;
            } else {
                {
                    UsbDevice named;
                    named.serial = entry.first;
                    named.port = entry.second;
                    devices.push_back(named);
                }
            }
        }
        return devices;
    }

    std::unique_ptr<Transport> open_transport(const std::string &port) override {
        std::unique_ptr<SerialPort> sp = SerialPort::open(port);
        /* the same pause and drop of stale input that tsigner does after it opens a port */
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        sp->discard_input(50);
        return std::unique_ptr<Transport>(std::move(sp));
    }

private:
    std::map<std::string, std::string> ports_;
};

}  // namespace

std::unique_ptr<DeviceProvider> make_system_provider(const std::map<std::string, std::string> &ports) {
    return std::unique_ptr<DeviceProvider>(new SystemProvider(ports));
}

}  // namespace pkcs11
}  // namespace tectrosigner
