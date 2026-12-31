/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

/* The parts of the device lookup that the tests run on sample data. This header is not installed. */

#include <functional>
#include <string>
#include <vector>

#include "tectrosigner/discovery.h"

namespace tectrosigner {

/**
 * Sets the firmware version and the product of a device from its bcdDevice. It is BCD, two digits for the major and
 * two for the minor: 0x0100 is firmware 1.0 and 0x0110 is 1.10. A value that is not BCD leaves the version unknown.
 */
void apply_firmware_version(UsbDevice &device, unsigned bcd_device);

/**
 * The revision of a Windows hardware ID, for example USB\VID_3975&PID_0007&REV_0100 gives 0x0100.
 *
 * @return false when the ID is not ours or has no REV_ part
 */
bool parse_windows_revision(const std::string &hardware_id, unsigned &bcd_device);

/**
 * Lists the devices in a copy of the Linux sysfs layout. It only reads files, so it builds on every system and tests
 * can run it on a prepared folder.
 *
 * @param tty_root  the folder to read, normally /sys/class/tty
 */
std::vector<UsbDevice> list_devices_sysfs(const std::string &tty_root);

/**
 * What a Windows device instance ID says, for example
 *   USB\VID_3975&PID_0007\1234ABCD5678EF90          the device itself, the serial is the last part
 *   USB\VID_3975&PID_0007&MI_00\7&2A1B3C4D&0&0000   an interface of it, the serial is on the parent
 * Windows makes up an ID with an & in the last part for a device that has no serial string, and then the serial stays
 * empty. The serial is in lower case.
 */
struct UsbInstanceId {
    bool ours = false;         /* vendor and product ID are those of TectroSigner PQ */
    bool is_interface = false; /* an interface of a composite device, ask the parent for the serial */
    std::string serial;
};

/** Parses a Windows device instance ID. It is plain text parsing, so it builds and is tested on every system. */
UsbInstanceId parse_windows_instance_id(const std::string &id);

/**
 * What the pnpinfo string of a FreeBSD device says (the sysctl value dev.umodem.N.%pnpinfo), for example
 *   vendor=0x3975 product=0x0007 devclass=0x02 devsubclass=0x02 devproto=0x01 sernum="1234abcd5678ef90" mode=host
 * The serial is the text of sernum, and stays empty when there is none.
 */
struct UsbPnpInfo {
    bool ours = false; /* vendor and product ID are those of TectroSigner PQ */
    std::string serial;
    bool has_release = false;
    unsigned release = 0; /* bcdDevice, from release=0x0100 */
};

/** Parses a FreeBSD pnpinfo string. It is plain text parsing, so it builds and is tested on every system. */
UsbPnpInfo parse_freebsd_pnpinfo(const std::string &pnpinfo);

/**
 * Reads a text value like sysctlbyname does.
 *
 * @return false when the name does not exist
 */
using SysctlReader = std::function<bool(const std::string &name, std::string &value)>;

/**
 * The FreeBSD lookup with a given reader. For N = 0, 1, 2 and so on it reads dev.umodem.N.%pnpinfo and
 * dev.umodem.N.ttyname until the pnpinfo is missing. The port of a device is /dev/cua plus the ttyname (U0 gives
 * /dev/cuaU0), and empty while there is no ttyname. It only calls the reader, so tests can give it sample values.
 */
std::vector<UsbDevice> list_devices_umodem(const SysctlReader &read);

/**
 * The same as find_port() with another source of the device list, so that tests can run it on sample data.
 *
 * @param lister   returns the devices
 * @param poll_ms  the time between two reads of the list while it waits
 */
FindResult find_port_in(const std::function<std::vector<UsbDevice>()> &lister, const std::string &serial, int wait_ms,
                        int poll_ms = 200);

}  // namespace tectrosigner
