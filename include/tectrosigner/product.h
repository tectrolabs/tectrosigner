/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <cstdint>

/*
 * What the host must know about the device before it talks to it. This is the one place for these values, and they
 * must match the firmware.
 *
 * The version rule: the major version of the firmware identifies the product (1 is TectroSigner PQ), the minor version
 * is a revision of the same product, and the protocol version is checked separately, for compatibility.
 */
namespace tectrosigner {

/** The USB vendor ID of TectroSigner devices. */
constexpr uint16_t kUsbVendorId = 0x3975;
/** The USB product ID of TectroSigner PQ. */
constexpr uint16_t kUsbProductId = 0x0007;
/** The version of the protocol of the session, sent in the HELLO. */
constexpr uint8_t kProtocolVersion = 1;
/** The hardware version of TectroSigner PQ, 1.0. The PKCS#11 module reports it in the token and the slot information. */
constexpr uint8_t kHardwareVersionMajor = 1;
constexpr uint8_t kHardwareVersionMinor = 0;

/**
 * The name of the product for a major version of the firmware, from a table in the library.
 *
 * @return the name, for example "TectroSigner PQ" for 1, or null when this version of the library does not know the
 *         major version (a newer model)
 */
const char *product_name(uint8_t firmware_major);

}  // namespace tectrosigner
