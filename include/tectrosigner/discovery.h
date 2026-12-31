/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "tectrosigner/product.h"

namespace tectrosigner {

/** A device that is plugged in. */
struct UsbDevice {
    std::string serial; /* the USB serial number string of the descriptor */
    std::string port;   /* the serial port of the system, empty while its driver has not attached yet */
    /* The firmware version from bcdDevice, which the host reads without a session. It is BCD, two digits for the major
   * and two for the minor, so 0x0110 is 1.10. firmware_known is false when the system gave no bcdDevice, or a value
   * that is not BCD. */
    bool firmware_known = false;
    uint8_t firmware_major = 0;
    uint8_t firmware_minor = 0;
    /* The name of the product for firmware_major, from the table of the library (see product.h). Empty when
   * firmware_known is false, or when the major version is not in the table, which means a newer model. */
    std::string product;
};

/** True where the system can look the device up (macOS, Linux, FreeBSD and Windows). */
bool lookup_supported();

/**
 * Lists the USB devices with the vendor and product ID of TectroSigner PQ.
 *
 * @return the devices, empty where the lookup is not supported
 */
std::vector<UsbDevice> list_devices();

/** The outcome of find_port(). */
struct FindResult {
    enum Kind {
        Found,       /* port is set */
        NoDevice,    /* no TectroSigner device on USB at all */
        WrongSerial, /* devices exist but none with this serial, probably the wrong device key file */
        NoPort,      /* the device is there but has no serial port */
        Ambiguous,   /* more than one device with this serial */
        Unsupported, /* this system has no lookup */
        UnknownModel /* the device has a firmware major version that this library does not know (a newer model) */
    };

    Kind kind = NoDevice;
    std::string port;
    std::string message; /* why it failed, one or more lines, empty when Found */
};

/**
 * Finds the port of the device with a USB serial. It waits for a device that has just been plugged in and has no port
 * yet.
 *
 * @param serial   the serial, in any case, normally PublicKeyFile::serial()
 * @param wait_ms  the longest wait for the port, in milliseconds
 * @return the port, or the reason there is none (FindResult::message is meant for a person)
 */
FindResult find_port(const std::string &serial, int wait_ms = 4000);

}  // namespace tectrosigner
