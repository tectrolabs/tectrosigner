/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* A manual test against a real device. It opens a session, sends INFO and GET_ENTROPY once and prints the result.
 * It does not log in and changes nothing on the device. It is not part of ctest.
 *   live_test <device.pub> [port] */
#include <chrono>
#include <cstdio>
#include <set>
#include <string>
#include <thread>

#include "tectrosigner/device.h"
#include "tectrosigner/discovery.h"
#include "tectrosigner/serial_port.h"
#include "tectrosigner/status.h"

using namespace tectrosigner;

int main(int argc, char **argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: live_test <device.pub> [port]\n");
        return 2;
    }
    try {
        PublicKeyFile key = PublicKeyFile::load(argv[1]);
        std::printf("key file serial:  %s\n", key.serial().c_str());

        std::string port;
        if (argc > 2) {
            port = argv[2];
        } else {
            FindResult f = find_port(key.serial());
            if (f.kind != FindResult::Found) {
                std::fprintf(stderr, "%s\n", f.message.c_str());
                return 1;
            }
            port = f.port;
        }
        std::printf("port:             %s\n", port.c_str());

        std::unique_ptr<SerialPort> sp = SerialPort::open(port);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        sp->discard_input(50);

        auto t0 = std::chrono::steady_clock::now();
        std::unique_ptr<Device> dev = Device::open(*sp, key);
        auto t1 = std::chrono::steady_clock::now();
        std::printf("session open:     %lld ms\n",
                    static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count()));

        DeviceInfo i = dev->info();
        std::printf("INFO serial:      %s (%s)\n", i.serial.c_str(),
                    i.serial == key.serial() ? "matches the key file" : "DIFFERS");
        std::printf("INFO firmware:    %u.%u\n", i.firmware_major, i.firmware_minor);
        std::printf("INFO protocol:    %u\n", i.protocol_version);
        std::printf("INFO state:       %u\n", static_cast<unsigned>(i.state));
        std::printf("INFO protection:  %u\n", static_cast<unsigned>(i.protection));
        std::printf("INFO flags:       0x%02x\n", i.flags);

        Bytes e = dev->random_block(RandomSource::Entropy);
        std::set<int> distinct(e.begin(), e.end());
        unsigned long sum = 0;
        for (uint8_t b : e) {
            sum += b;
        }
        std::printf("ENTROPY block:    %zu bytes, first 16: ", e.size());
        for (int k = 0; k < 16; k++) {
            std::printf("%02x", e[k]);
        }
        std::printf("\n");
        std::printf("ENTROPY sanity:   %zu distinct byte values, mean %.2f (expect 256 and about 127.5)\n",
                    distinct.size(), static_cast<double>(sum) / static_cast<double>(e.size()));
        return 0;
    } catch (const Error &e) {
        std::fprintf(stderr, "error (%d): %s\n", static_cast<int>(e.kind()), e.what());
    } catch (const std::exception &e) {
        std::fprintf(stderr, "error: %s\n", e.what());
    }
    return 1;
}
