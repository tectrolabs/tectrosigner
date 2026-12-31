/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include <windows.h>

#include <cfgmgr32.h>
#include <setupapi.h>

#include <cstring>
#include <string>
#include <vector>

#include "discovery/discovery_internals.h"

namespace tectrosigner {
namespace detail {
namespace {

/* GUID_DEVINTERFACE_COMPORT, written out so that no import library of the GUID is needed. */
const GUID kComPortGuid = {0x86E0D1E0, 0x8089, 0x11D0, {0x9C, 0xE4, 0x08, 0x00, 0x3E, 0x30, 0x1F, 0x73}};

std::string instance_id_of(DEVINST inst) {
    char buf[MAX_DEVICE_ID_LEN + 1] = {0};
    if (CM_Get_Device_IDA(inst, buf, MAX_DEVICE_ID_LEN, 0) != CR_SUCCESS) {
        return std::string();
    }
    return buf;
}

/* The hardware IDs of a device (a list of strings), for the revision of the USB device: USB\VID_3975&PID_0007&REV_0100. */
bool revision_of(DEVINST inst, unsigned &bcd_device) {
    char buf[1024] = {0};
    ULONG size = sizeof buf - 2;
    if (CM_Get_DevNode_Registry_PropertyA(inst, CM_DRP_HARDWAREID, nullptr, buf, &size, 0) != CR_SUCCESS) {
        return false;
    }
    for (const char *p = buf; *p; p += std::strlen(p) + 1) {
        if (parse_windows_revision(p, bcd_device)) {
            return true;
        }
    }
    return false;
}

/* The name of the port ("COM5") from the registry key of the device. */
std::string port_name(HDEVINFO set, SP_DEVINFO_DATA &data) {
    HKEY key = SetupDiOpenDevRegKey(set, &data, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ);
    if (key == INVALID_HANDLE_VALUE) {
        return std::string();
    }
    char name[64] = {0};
    DWORD size = sizeof name - 1, type = 0;
    LONG rc = RegQueryValueExA(key, "PortName", nullptr, &type, reinterpret_cast<LPBYTE>(name), &size);
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS || type != REG_SZ) {
        return std::string();
    }
    return name;
}

}  // namespace

/* Every COM port that is present, and from its device instance ID the vendor, product and serial.
 * A COM port of a composite device is an interface, so its parent holds the serial. */
std::vector<UsbDevice> windows_list_devices() {
    std::vector<UsbDevice> out;
    HDEVINFO set = SetupDiGetClassDevsA(&kComPortGuid, nullptr, nullptr, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (set == INVALID_HANDLE_VALUE) {
        return out;
    }
    for (DWORD i = 0;; i++) {
        SP_DEVINFO_DATA data;
        data.cbSize = sizeof data;
        if (!SetupDiEnumDeviceInfo(set, i, &data)) {
            break;
        }

        UsbInstanceId id = parse_windows_instance_id(instance_id_of(data.DevInst));
        if (!id.ours) {
            continue;
        }
        DEVINST usb_node = data.DevInst; /* the node of the USB device, which holds the serial and the revision */
        if (id.is_interface) {
            DEVINST parent = 0;
            if (CM_Get_Parent(&parent, data.DevInst, 0) != CR_SUCCESS) {
                continue;
            }
            id = parse_windows_instance_id(instance_id_of(parent));
            if (!id.ours) {
                continue;
            }
            usb_node = parent;
        }
        UsbDevice dev;
        dev.serial = id.serial;
        unsigned release = 0;
        if (revision_of(usb_node, release)) {
            apply_firmware_version(dev, release);
        }
        dev.port = port_name(set, data);
        out.push_back(dev);
    }
    SetupDiDestroyDeviceInfoList(set);
    return out;
}

}  // namespace detail
}  // namespace tectrosigner
