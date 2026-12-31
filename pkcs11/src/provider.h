/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "tectrosigner/discovery.h"
#include "tectrosigner/transport.h"

namespace tectrosigner {
namespace pkcs11 {

/* Where the module gets its devices from. The real one looks at USB and opens serial ports. The tests give one that
 * hands out fake devices. */
class DeviceProvider {
public:
    virtual ~DeviceProvider() = default;

    /* The devices that are plugged in. The serial is in lower case, the port is empty while it is not attached yet. */
    virtual std::vector<UsbDevice> list_devices() = 0;

    /* Opens the port exclusively and drops what is on the line. Throws IoError, or PortBusyError when it is held. */
    virtual std::unique_ptr<Transport> open_transport(const std::string &port) = 0;
};

/* The provider of the real system. ports holds the ports of the configuration (needed where there is no lookup). */
std::unique_ptr<DeviceProvider> make_system_provider(const std::map<std::string, std::string> &ports);

}  // namespace pkcs11
}  // namespace tectrosigner
