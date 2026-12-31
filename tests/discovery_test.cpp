/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "keys.h"
#include "support.h"
#include "discovery/discovery_internals.h"

using namespace tectrosigner;
using namespace tstest;

[[maybe_unused]] static void put(const std::string &path, const std::string &text) {
    std::ofstream f(path);
    f << text;
}

/* ---- find_port_in with a fake list of devices ---- */
static void test_find() {
    const std::string ser = "3fa9-0c71-d2e8-b456";
    auto one = [&] { return std::vector<UsbDevice>{{ser, "/dev/ttyACM0"}}; };
    FindResult r = find_port_in(one, ser, 0);
    check(r.kind == FindResult::Found && r.port == "/dev/ttyACM0" && r.message.empty(), "one device is found");

    r = find_port_in(one, "3FA9-0C71-D2E8-B456", 0);
    check(r.kind == FindResult::Found, "the serial is matched without regard to case");

    auto none = [] { return std::vector<UsbDevice>{}; };
    r = find_port_in(none, ser, 0);
    check(r.kind == FindResult::NoDevice && r.message.find("no TectroSigner PQ device") == 0, "no device at all");

    auto other = [] { return std::vector<UsbDevice>{{"1111-2222-3333-4444", "/dev/ttyACM1"}}; };
    r = find_port_in(other, ser, 0);
    check(r.kind == FindResult::WrongSerial && r.message.find("1111-2222-3333-4444") != std::string::npos &&
                  r.message.find("wrong device key file") != std::string::npos,
          "another serial lists the devices found");

    /* what the system says about a device may hold control characters, which must not reach the terminal */
    auto hostile = [] { return std::vector<UsbDevice>{{"ab\x1b[2Jcd\nforged", "/dev/tty\x07"}}; };
    r = find_port_in(hostile, ser, 0);
    check(r.kind == FindResult::WrongSerial && r.message.find('\x1b') == std::string::npos &&
                  r.message.find('\x07') == std::string::npos &&
                  r.message.find("ab\\x1b[2Jcd\\x0aforged") != std::string::npos &&
                  r.message.find("/dev/tty\\x07") != std::string::npos,
          "the serial and the port of a device are shown with the control characters escaped");

    auto two = [&] { return std::vector<UsbDevice>{{ser, "/dev/ttyACM0"}, {ser, "/dev/ttyACM1"}}; };
    r = find_port_in(two, ser, 0);
    check(r.kind == FindResult::Ambiguous, "two devices with one serial");

    auto noport = [&] { return std::vector<UsbDevice>{{ser, ""}}; };
    r = find_port_in(noport, ser, 30, 10);
    check(r.kind == FindResult::NoPort, "a device without a port after the wait");

    int calls = 0;
    auto late = [&] {
        calls++;
        return std::vector<UsbDevice>{{ser, calls >= 3 ? "/dev/ttyACM0" : ""}};
    };
    r = find_port_in(late, ser, 2000, 5);
    check(r.kind == FindResult::Found && calls == 3, "the port appears while it waits");
}

/* ---- Windows device instance IDs, pure text so it is tested everywhere ---- */
static void test_instance_ids() {
    UsbInstanceId a = parse_windows_instance_id("USB\\VID_3975&PID_0007\\1234ABCD5678EF90");
    check(a.ours && !a.is_interface && a.serial == "1234abcd5678ef90", "device node with a serial");
    a = parse_windows_instance_id("usb\\vid_3975&pid_0007\\1234abcd5678ef90");
    check(a.ours && a.serial == "1234abcd5678ef90", "lower case input");
    a = parse_windows_instance_id("USB\\VID_3975&PID_0007&MI_00\\7&2A1B3C4D&0&0000");
    check(a.ours && a.is_interface && a.serial.empty(), "interface of a composite device");
    a = parse_windows_instance_id("USB\\VID_3975&PID_0007\\6&1A2B3C&0&2");
    check(a.ours && !a.is_interface && a.serial.empty(), "a made up ID means no serial");
    check(!parse_windows_instance_id("USB\\VID_3975&PID_0008\\1234ABCD5678EF90").ours, "another product");
    check(!parse_windows_instance_id("USB\\VID_3975&PID_00070\\ABCD").ours, "a product that starts alike");
    check(!parse_windows_instance_id("USB\\VID_0403&PID_6001\\A1B2").ours, "another vendor");
    check(!parse_windows_instance_id("FTDIBUS\\VID_3975+PID_0007\\0000").ours, "not a USB ID");
    check(!parse_windows_instance_id("").ours && !parse_windows_instance_id("USB\\VID_3975&PID_0007").ours,
          "empty and short IDs");
}

#ifndef _WIN32
/* ---- the sysfs lookup on a copy of the layout ---- */
static void make_device(const std::string &root, const std::string &tty, const std::string &usbname,
                        const std::string &vid, const std::string &pid, const std::string &serial,
                        const std::string &bcd = std::string()) {
    const std::string usb = root + "/usb/" + usbname;
    const std::string iface = usb + "/" + usbname + ":1.0";
    mkdir((root + "/usb/" + usbname).c_str(), 0755);
    mkdir(iface.c_str(), 0755);
    put(usb + "/idVendor", vid + "\n");
    put(usb + "/idProduct", pid + "\n");
    if (!serial.empty()) {
        put(usb + "/serial", serial + "\n");
    }
    if (!bcd.empty()) {
        put(usb + "/bcdDevice", bcd + "\n");
    }
    mkdir((root + "/tty/" + tty).c_str(), 0755);
    /* like the kernel: tty/ttyACM0/device is a link to the USB interface */
    if (symlink(("../../usb/" + usbname + "/" + usbname + ":1.0").c_str(),
                (root + "/tty/" + tty + "/device").c_str()) != 0) {
        check(false, "the test link of the tty is made");
    }
}

static void test_sysfs() {
    const std::string root = make_temp_dir("ts_sysfs_");
    if (root.empty()) {
        check(false, "temporary folder");
        return;
    }
    mkdir((root + "/tty").c_str(), 0755);
    mkdir((root + "/usb").c_str(), 0755);

    check(list_devices_sysfs(root + "/missing").empty(), "a missing folder gives an empty list");
    check(list_devices_sysfs(root + "/tty").empty(), "an empty folder gives an empty list");

    make_device(root, "ttyACM0", "1-1", "3975", "0007", "3fa9-0c71-d2e8-b456", "0100");
    make_device(root, "ttyACM1", "1-2", "0403", "6001", "FTDI0001"); /* another vendor */
    make_device(root, "ttyACM2", "1-3", "3975", "0008",
                "3fa9-0000-0000-0000"); /* the vendor of the device, another product */
    make_device(root, "ttyACM3", "1-4", "3975", "0007", "aaaa-bbbb-cccc-dddd", "0201");
    make_device(root, "ttyACM4", "1-5", "3975", "0007", "");      /* no serial string */
    make_device(root, "ttyS0", "1-6", "3975", "0007", "ignored"); /* not a CDC port */
    mkdir((root + "/tty/ttyACM9").c_str(), 0755);                 /* no device link */

    std::vector<UsbDevice> d = list_devices_sysfs(root + "/tty");
    bool a = false, b = false, c = false;
    for (const UsbDevice &x : d) {
        if (x.serial == "3fa9-0c71-d2e8-b456" && x.port == "/dev/ttyACM0") {
            a = true;
        }
        if (x.serial == "aaaa-bbbb-cccc-dddd" && x.port == "/dev/ttyACM3") {
            b = true;
        }
        if (x.serial.empty() && x.port == "/dev/ttyACM4") {
            c = true;
        }
    }
    check(d.size() == 3 && a && b && c, "only the devices of the vendor and product on ttyACM ports are listed");
    for (const UsbDevice &x : d) {
        if (x.port == "/dev/ttyACM0") {
            check(x.firmware_known && x.firmware_major == 1 && x.firmware_minor == 0 && x.product == "TectroSigner PQ",
                  "sysfs: bcdDevice 0100 is firmware 1.0 of TectroSigner PQ");
        }
        if (x.port == "/dev/ttyACM3") {
            check(x.firmware_known && x.firmware_major == 2 && x.firmware_minor == 1 && x.product.empty(),
                  "sysfs: bcdDevice 0201 is firmware 2.1, a model that is not in the table");
        }
        if (x.port == "/dev/ttyACM4") {
            check(!x.firmware_known, "sysfs: no bcdDevice file, no firmware version");
        }
    }
    FindResult newer = find_port_in([&] { return list_devices_sysfs(root + "/tty"); }, "aaaa-bbbb-cccc-dddd", 0);
    check(newer.kind == FindResult::UnknownModel &&
                  newer.message.find("needs a newer version of tsigner") != std::string::npos,
          "a newer model is refused before any session");

    FindResult r = find_port_in([&] { return list_devices_sysfs(root + "/tty"); }, "3FA9-0C71-D2E8-B456", 0);
    check(r.kind == FindResult::Found && r.port == "/dev/ttyACM0", "find through the sysfs copy");

    std::string cmd = "rm -rf '" + root + "'";
    if (std::system(cmd.c_str()) != 0) {
        std::fprintf(stderr, "could not remove %s\n", root.c_str());
    }
}

#endif

/* ---- the real system: it must not crash, whatever is plugged in ---- */
static void test_live() {
    std::vector<UsbDevice> d = list_devices();
    check(d.size() < 1000, "list_devices runs on this system");
    FindResult r = find_port("0000-0000-0000-0000", 0);
    check(r.kind != FindResult::Found, "a serial that does not exist is not found");
    if (!lookup_supported()) {
        check(r.kind == FindResult::Unsupported, "no lookup is reported as such");
    }
    std::printf("note: %zu TectroSigner device(s) on USB here\n", d.size());
}

/* ---- FreeBSD: the pnpinfo text and the lookup through the sysctl values ---- */
static void test_freebsd_parse() {
    UsbPnpInfo i = parse_freebsd_pnpinfo(
            "vendor=0x3975 product=0x0007 devclass=0x02 devsubclass=0x02 devproto=0x01 sernum=\"1234abcd5678ef90\" "
            "release=0x0100 mode=host intclass=0x02 intsubclass=0x02 intprotocol=0x01 ");
    check(i.ours && i.serial == "1234abcd5678ef90", "the sample pnpinfo of a board");
    i = parse_freebsd_pnpinfo("vendor=0x3975 product=0x0007 sernum=\"1234ABCD5678EF90\"");
    check(i.ours && i.serial == "1234ABCD5678EF90", "no more fields, the serial keeps its case");
    i = parse_freebsd_pnpinfo("sernum=\"abc\" product=0x0007 vendor=0x3975");
    check(i.ours && i.serial == "abc", "the order of the fields does not matter");
    i = parse_freebsd_pnpinfo("vendor=0x3975 product=0x0007 devclass=0x02");
    check(i.ours && i.serial.empty(), "a device without a serial");
    i = parse_freebsd_pnpinfo("vendor=0x3975 product=0x0007 sernum=\"\" release=0x0100");
    check(i.ours && i.serial.empty(), "an empty serial");
    i = parse_freebsd_pnpinfo("vendor=0x0403 product=0x6001 sernum=\"A50285BI\"");
    check(!i.ours && i.serial.empty(), "another vendor is not ours and gives no serial");
    i = parse_freebsd_pnpinfo("vendor=0x3975 product=0x0008 sernum=\"x\"");
    check(!i.ours, "another product is not ours");
    i = parse_freebsd_pnpinfo("vendor=14709 product=7 sernum=\"d\"");
    check(i.ours && i.serial == "d", "decimal numbers work too");
    i = parse_freebsd_pnpinfo("vendor=0x3975 product=0x0007 sernum=\"has space\" mode=host");
    check(i.ours && i.serial == "has space", "a quoted serial can hold a space");
    i = parse_freebsd_pnpinfo("");
    check(!i.ours && i.serial.empty(), "an empty string");
    i = parse_freebsd_pnpinfo("vendor=0x3975 product= sernum=\"d\"");
    check(!i.ours, "a missing product is not ours");
    i = parse_freebsd_pnpinfo("garbage = = \"\" vendor");
    check(!i.ours, "garbage does not crash");
    i = parse_freebsd_pnpinfo("vendor=0x3975 product=0x0007 sernum=\"open");
    check(i.ours && i.serial == "open", "an unclosed quote ends at the end of the text");
}

/* A reader over a table, like sysctlbyname over the umodem devices. */
static SysctlReader table(const std::map<std::string, std::string> &t, int *calls = nullptr) {
    return [&t, calls](const std::string &name, std::string &value) {
        if (calls) {
            (*calls)++;
        }
        auto it = t.find(name);
        if (it == t.end()) {
            return false;
        }
        value = it->second;
        return true;
    };
}

static std::string pnp_of(const std::string &serial) {
    return "vendor=0x3975 product=0x0007 devclass=0x02 devsubclass=0x02 devproto=0x01 sernum=\"" + serial +
           "\" release=0x0100 mode=host";
}

static std::string key(int n, const char *what) {
    return "dev.umodem." + std::to_string(n) + "." + what;
}

/* zero devices */
static void test_freebsd_zero_and_one_device() {
    std::map<std::string, std::string> none;
    check(list_devices_umodem(table(none)).empty(), "zero devices: an empty list");
    FindResult r = find_port_in([&] { return list_devices_umodem(table(none)); }, "1234abcd5678ef90", 0);
    check(r.kind == FindResult::NoDevice && r.message.find("no TectroSigner PQ device") == 0,
          "zero devices: the lookup fails as on the other systems");

    /* one device */
    std::map<std::string, std::string> one = {{key(0, "%pnpinfo"), pnp_of("1234abcd5678ef90")},
                                              {key(0, "ttyname"), "U0"}};
    std::vector<UsbDevice> d = list_devices_umodem(table(one));
    check(d.size() == 1 && d[0].serial == "1234abcd5678ef90" && d[0].port == "/dev/cuaU0",
          "one device: serial and port /dev/cuaU0");
    r = find_port_in([&] { return list_devices_umodem(table(one)); }, "1234abcd5678ef90", 0);
    check(r.kind == FindResult::Found && r.port == "/dev/cuaU0", "one device: found by its serial");
    r = find_port_in([&] { return list_devices_umodem(table(one)); }, "1234ABCD5678EF90", 0);
    check(r.kind == FindResult::Found && r.port == "/dev/cuaU0", "the case of the serial does not matter");
    r = find_port_in([&] { return list_devices_umodem(table(one)); }, "0000111122223333", 0);
    check(r.kind == FindResult::WrongSerial &&
                  r.message.find("serial 1234abcd5678ef90  port /dev/cuaU0") != std::string::npos &&
                  r.message.find("probably the wrong device key file") != std::string::npos,
          "one device, another serial: it fails and lists the device found");
}

/* two devices: the right one is picked without a port */
static void test_freebsd_two_devices() {
    FindResult r;
    std::vector<UsbDevice> d;
    std::map<std::string, std::string> two = {{key(0, "%pnpinfo"), pnp_of("1111222233334444")},
                                              {key(0, "ttyname"), "U0"},
                                              {key(1, "%pnpinfo"), pnp_of("1234abcd5678ef90")},
                                              {key(1, "ttyname"), "U1"}};
    d = list_devices_umodem(table(two));
    check(d.size() == 2 && d[0].port == "/dev/cuaU0" && d[1].port == "/dev/cuaU1", "two devices: both ports");
    r = find_port_in([&] { return list_devices_umodem(table(two)); }, "1234abcd5678ef90", 0);
    check(r.kind == FindResult::Found && r.port == "/dev/cuaU1",
          "two devices: the one with the serial of the key file is used");
    r = find_port_in([&] { return list_devices_umodem(table(two)); }, "1111222233334444", 0);
    check(r.kind == FindResult::Found && r.port == "/dev/cuaU0", "two devices: and the other one for the other key");
    r = find_port_in([&] { return list_devices_umodem(table(two)); }, "5555666677778888", 0);
    check(r.kind == FindResult::WrongSerial && r.message.find("1111222233334444") != std::string::npos &&
                  r.message.find("1234abcd5678ef90") != std::string::npos,
          "two devices, no match: both are listed");
    std::map<std::string, std::string> twin = {{key(0, "%pnpinfo"), pnp_of("1234abcd5678ef90")},
                                               {key(0, "ttyname"), "U0"},
                                               {key(1, "%pnpinfo"), pnp_of("1234abcd5678ef90")},
                                               {key(1, "ttyname"), "U1"}};
    r = find_port_in([&] { return list_devices_umodem(table(twin)); }, "1234abcd5678ef90", 0);
    check(r.kind == FindResult::Ambiguous, "two devices with the same serial: ambiguous");
}

/* the walk skips what is not ours and ends at the first missing number */
static void test_freebsd_walk() {
    std::vector<UsbDevice> d;
    std::map<std::string, std::string> mixed = {{key(0, "%pnpinfo"), "vendor=0x0403 product=0x6001 sernum=\"FTDI1\""},
                                                {key(0, "ttyname"), "U0"},
                                                {key(1, "%pnpinfo"), pnp_of("1234abcd5678ef90")},
                                                {key(1, "ttyname"), "U1"},
                                                {key(3, "%pnpinfo"), pnp_of("3333333333333333")},
                                                {key(3, "ttyname"), "U3"}};
    int calls = 0;
    d = list_devices_umodem(table(mixed, &calls));
    check(d.size() == 1 && d[0].port == "/dev/cuaU1",
          "another vendor is skipped, and the walk ends at the gap (2 is missing, so 3 is not read)");
    check(calls == 4, "the walk reads the pnpinfo of 0, 1 and 2 and the ttyname of ours only");
}

/* a device without a ttyname has no port yet */
static void test_freebsd_without_port() {
    std::vector<UsbDevice> d;
    FindResult r;
    std::map<std::string, std::string> notty = {{key(0, "%pnpinfo"), pnp_of("1234abcd5678ef90")}};
    d = list_devices_umodem(table(notty));
    check(d.size() == 1 && d[0].port.empty(), "no ttyname: no port yet");
    r = find_port_in([&] { return list_devices_umodem(table(notty)); }, "1234abcd5678ef90", 0);
    check(r.kind == FindResult::NoPort, "no ttyname: the lookup says the device has no port");
    std::map<std::string, std::string> badtty = {{key(0, "%pnpinfo"), pnp_of("1234abcd5678ef90")},
                                                 {key(0, "ttyname"), "../x"}};
    check(list_devices_umodem(table(badtty))[0].port.empty(), "a ttyname with a slash is refused");
}

/* ten or more devices */
static void test_freebsd_many_devices() {
    std::vector<UsbDevice> d;
    std::map<std::string, std::string> many;
    for (int n = 0; n < 12; n++) {
        many[key(n, "%pnpinfo")] = pnp_of(n == 11 ? "1234abcd5678ef90" : "000000000000000" + std::to_string(n % 10));
        many[key(n, "ttyname")] = "U" + std::to_string(n);
    }
    d = list_devices_umodem(table(many));
    check(d.size() == 12 && d[11].port == "/dev/cuaU11", "twelve devices are all read");
}

static void test_freebsd_lookup() {
    test_freebsd_zero_and_one_device();
    test_freebsd_two_devices();
    test_freebsd_walk();
    test_freebsd_without_port();
    test_freebsd_many_devices();
}

/* ---- the version rule: the major version is the product, the minor a revision ---- */
static void test_firmware_version() {
    check(std::string(product_name(1)) == "TectroSigner PQ" && product_name(2) == nullptr && product_name(0) == nullptr,
          "the table knows major version 1 only");
    UsbDevice d;
    apply_firmware_version(d, 0x0100);
    check(d.firmware_known && d.firmware_major == 1 && d.firmware_minor == 0 && d.product == "TectroSigner PQ",
          "bcdDevice 0x0100 is firmware 1.0");
    apply_firmware_version(d, 0x0103);
    check(d.firmware_major == 1 && d.firmware_minor == 3 && d.product == "TectroSigner PQ",
          "any minor of a known major is accepted");
    apply_firmware_version(d, 0x0200);
    check(d.firmware_major == 2 && d.product.empty(), "an unknown major gives no product");
    apply_firmware_version(d, 0x0110);
    check(d.firmware_known && d.firmware_major == 1 && d.firmware_minor == 10 && d.product == "TectroSigner PQ",
          "bcdDevice is BCD: 0x0110 is firmware 1.10, not 1.16");
    apply_firmware_version(d, 0x0109);
    check(d.firmware_major == 1 && d.firmware_minor == 9, "0x0109 is firmware 1.9");
    apply_firmware_version(d, 0x1299);
    check(d.firmware_known && d.firmware_major == 12 && d.firmware_minor == 99 && d.product.empty(),
          "0x1299 is firmware 12.99");
    apply_firmware_version(d, 0x011A);
    check(!d.firmware_known && d.product.empty(), "a value that is not BCD gives no version");
    apply_firmware_version(d, 0x0A00);
    check(!d.firmware_known, "a major that is not BCD gives no version");

    unsigned bcd = 0;
    check(parse_windows_revision("USB\\VID_3975&PID_0007&REV_0100", bcd) && bcd == 0x0100,
          "a Windows hardware ID with the revision");
    check(parse_windows_revision("usb\\vid_3975&pid_0007&rev_01ab", bcd) && bcd == 0x01AB, "in any case");
    check(!parse_windows_revision("USB\\VID_3975&PID_0007", bcd) &&
                  !parse_windows_revision("USB\\VID_0403&PID_6001&REV_0100", bcd) &&
                  !parse_windows_revision("USB\\VID_3975&PID_0007&REV_01", bcd) &&
                  !parse_windows_revision("USB\\VID_3975&PID_0007&REV_01ZZ", bcd),
          "no revision, another product or a bad revision gives false");

    UsbPnpInfo p = parse_freebsd_pnpinfo(pnp_of("1234abcd5678ef90"));
    check(p.ours && p.has_release && p.release == 0x0100, "FreeBSD: release=0x0100 is the bcdDevice");
    p = parse_freebsd_pnpinfo("vendor=0x3975 product=0x0007 sernum=\"x\"");
    check(p.ours && !p.has_release, "FreeBSD: no release, no firmware version");
    std::map<std::string, std::string> two = {{key(0, "%pnpinfo"), pnp_of("1234abcd5678ef90")},
                                              {key(0, "ttyname"), "U0"}};
    std::vector<UsbDevice> found = list_devices_umodem(table(two));
    check(found.size() == 1 && found[0].firmware_major == 1 && found[0].product == "TectroSigner PQ",
          "FreeBSD: the lookup carries the version");

    auto newer = [] {
        UsbDevice n;
        n.serial = "1234abcd5678ef90";
        n.port = "/dev/ttyACM0";
        apply_firmware_version(n, 0x0200);
        return std::vector<UsbDevice>{n};
    };
    FindResult r = find_port_in(newer, "1234abcd5678ef90", 0);
    check(r.kind == FindResult::UnknownModel && r.message.find("firmware 2.0") != std::string::npos,
          "a newer model is refused with its version");
    auto unknown = [] {
        UsbDevice n;
        n.serial = "1234abcd5678ef90";
        n.port = "/dev/ttyACM0";
        return std::vector<UsbDevice>{n};
    };
    check(find_port_in(unknown, "1234abcd5678ef90", 0).kind == FindResult::Found,
          "no bcdDevice, no refusal before the session");
}

int main() {
    test_freebsd_parse();
    test_freebsd_lookup();
    test_find();
    test_firmware_version();
#ifndef _WIN32
    test_sysfs();
#endif
    test_instance_ids();
    test_live();
    return summary("discovery");
}
