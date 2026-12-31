/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* The commands info, health, entropy, noise, noise1, noise2 and stream, and tsigner -l. */

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>

#include "commands_impl.h"
#include "core/text_escape.h"
#include "tectrosigner/discovery.h"
#include "tectrosigner/status.h"

namespace tsigner {

using namespace tectrosigner;

namespace {

/* A text for a value of the device, and whether the value means that something is wrong. */
struct Described {
    const char *text;
    bool warn;
};

Described describe_state(DeviceState state) {
    switch (state) {
        case DeviceState::Uninitialized:
            return {"Uninitialized (no secrets set)", false};
        case DeviceState::Ready:
            return {"Ready", false};
        case DeviceState::Resetting:
            return {"Resetting (a factory reset is not finished)", true};
        case DeviceState::Tampered:
            return {"TAMPERED (keys without a valid state record, or damaged data)", true};
        case DeviceState::StorageError:
            return {"STORAGE ERROR (the storage did not work)", true};
        default:
            return {"unknown", true};
    }
}

Described describe_protection(Protection protection) {
    switch (protection) {
        case Protection::None:
            return {"off", false};
        case Protection::Soft:
        case Protection::Hard:
            return {"on", false};
        case Protection::NotAvailable:
            return {"not available", true};
        default:
            return {"unknown", true};
    }
}

std::string flag_bits(uint8_t flags) {
    std::string bits;
    for (int b = 0; b < 8; b++) {
        bits += (flags & (0x80 >> b)) ? '1' : '0';
    }
    return bits;
}

void print_flag_warnings(Context &c, uint8_t flags) {
    if (flags & kInfoFlagStorageWriteFailed) {
        c.con.say(
                "  WARNING: a storage write failed since power-up, the device worked around it. Replug it, and contact support if this warning comes back.\n");
    }
    if (flags & static_cast<uint8_t>(~(kInfoFlagInternalUse | kInfoFlagStorageWriteFailed))) {
        c.con.say("  WARNING: not a production unit (flags are not 0)\n");
    }
}

/* The serial as it is, and in groups of four. */
void print_serial(Context &c, const std::string &device_serial) {
    /* the text comes from the device, so a control character in it must not reach the terminal */
    const std::string serial = escape_control(device_serial);
    if (serial.size() != 16) {
        c.con.say("serial:           %s\n", serial.c_str());
        return;
    }
    const char *s = serial.c_str();
    c.con.say("serial:           %.4s%.4s%.4s%.4s (%.4s-%.4s-%.4s-%.4s)\n", s, s + 4, s + 8, s + 12, s, s + 4, s + 8,
              s + 12);
}

}  // namespace

int cmd_info(Context &c, const Args &) {
    DeviceInfo i;
    try {
        i = c.dev.info();
    } catch (const std::exception &e) {
        explain("info", e);
        return 1;
    }
    const Described state = describe_state(i.state);
    const Described protection = describe_protection(i.protection);
    c.con.say("product:          %s\n", i.product.c_str());
    print_serial(c, i.serial);
    c.con.say("firmware:         %u.%u\n", i.firmware_major, i.firmware_minor);
    c.con.say("protocol version: %u\n", i.protocol_version);
    c.con.say("device state:     %s\n", state.text);
    c.con.say("image write protection: %s\n", protection.text);
    c.con.say("flags:            0x%02x (%s)\n", i.flags, flag_bits(i.flags).c_str());
    const RetryStats rs = c.dev.retry_stats();
    c.con.say("command retries:  %llu\n", static_cast<unsigned long long>(rs.retries));
    c.con.say("sessions opened:  %llu\n", static_cast<unsigned long long>(rs.sessions));
    print_flag_warnings(c, i.flags);
    if (i.serial != c.key.serial()) {
        std::fprintf(stderr, "the serial of the device differs from the device key file\n");
        return 1;
    }
    c.con.say("serial matches the device key file\n");
    if (state.warn || protection.warn) {
        c.con.say("  WARNING: the storage is not in a normal state, slot and login commands will be refused\n");
    }
    return 0;
}

int cmd_health(Context &c, const Args &) {
    uint8_t st;
    try {
        st = c.dev.health_status();
    } catch (const std::exception &e) {
        explain("health", e);
        return 1;
    }
    c.con.say("health status: %u (%s)\n", st, status_text(st));
    return st != 0;
}

namespace {

enum class Fetch { Ok, Interrupted, Failed };

/* Reads one block. A failure is printed: a status of the device as "<where>: device status ..., <tail>", anything else
 * with the text of the error. */
Fetch fetch_block(Context &c, RandomSource src, const std::string &where, const char *tail, const char *what,
                  Bytes &out) {
    try {
        out = c.dev.random_block(src);
        return Fetch::Ok;
    } catch (const InterruptedError &) {
        return Fetch::Interrupted;
    } catch (const Error &e) {
        if (e.kind() == ErrorKind::DeviceStatus) {
            std::fprintf(stderr, "%s: device status %d (%s), %s\n", where.c_str(), e.status(), status_text(e.status()),
                         tail);
        } else {
            explain(what, e);
        }
    } catch (const std::exception &e) {
        explain(what, e);
    }
    return Fetch::Failed;
}

/* Puts the first n bytes of a block into the file, or shows the start of it when there is no file. */
bool put_block(Context &c, FILE *f, const Bytes &b, size_t n, int index) {
    if (!f) {
        c.con.say("block %d: %llu bytes, first 16: %s\n", index, static_cast<unsigned long long>(n),
                  hex(b.data(), 16).c_str());
        return true;
    }
    if (std::fwrite(b.data(), 1, n, f) == n) {
        return true;
    }
    std::fprintf(stderr, "cannot write %s\n", c.opt.out.c_str());
    return false;
}

/* The line after a download: the statistics with -s, otherwise the name of the file. */
void report_download(Context &c, uint64_t done, int64_t started_ms) {
    if (c.opt.stats) {
        /* the kilobytes are 1024 bytes, and the time runs from the first block to the closed file */
        const double secs = std::max(static_cast<double>(now_ms() - started_ms) / 1000.0, 0.001);
        c.con.say("Recorded %llu bytes to %s file, download speed: %.1f KB/s, retries: %llu, sessions: %llu\n",
                  static_cast<unsigned long long>(done), c.opt.out.c_str(), static_cast<double>(done) / 1024.0 / secs,
                  static_cast<unsigned long long>(c.dev.retry_stats().retries),
                  static_cast<unsigned long long>(c.dev.retry_stats().sessions));
    } else {
        c.con.say("wrote %s\n", c.opt.out.c_str());
    }
}

/* entropy, noise, noise1 and noise2. -n gives blocks of 16000 bytes and -b an exact number of bytes. */
int random_data(Context &c, RandomSource src) {
    const uint64_t want = c.opt.bytes >= 0 ? static_cast<uint64_t>(c.opt.bytes)
                                           : static_cast<uint64_t>(c.opt.count) * kRandomBlockBytes;
    FILE *f = nullptr;
    if (c.opt.have_out && (f = c.con.open_data(c.opt.out)) == nullptr) {
        std::fprintf(stderr, "cannot write %s\n", c.opt.out.c_str());
        return 1;
    }
    enum class End { Done, Interrupted, Failed };
    End end = End::Done;
    uint64_t done = 0;
    int index = 0;
    const int64_t started = now_ms();
    while (done < want) {
        if (c.stop_requested()) {
            end = End::Interrupted;
            break;
        }
        Bytes b;
        const Fetch got = fetch_block(c, src, "block " + std::to_string(index), "no data", "random data", b);
        if (got != Fetch::Ok) {
            end = got == Fetch::Interrupted ? End::Interrupted : End::Failed;
            break;
        }
        const size_t n = static_cast<size_t>(std::min<uint64_t>(b.size(), want - done));
        if (!put_block(c, f, b, n, index)) {
            end = End::Failed;
            break;
        }
        done += n;
        index++;
    }
    const bool close_failed = f && std::fclose(f) != 0;
    if (end == End::Interrupted) { /* the file keeps the blocks written so far, and there is no statistics line */
        std::fprintf(stderr, "interrupted after %llu bytes\n", static_cast<unsigned long long>(done));
        return 130;
    }
    if (f && end == End::Done && !close_failed) {
        report_download(c, done, started);
    }
    return end == End::Failed || close_failed;
}

}  // namespace

int cmd_entropy(Context &c, const Args &) {
    return random_data(c, RandomSource::Entropy);
}

int cmd_noise(Context &c, const Args &) {
    return random_data(c, RandomSource::Noise);
}

int cmd_noise1(Context &c, const Args &) {
    return random_data(c, RandomSource::Noise1);
}

int cmd_noise2(Context &c, const Args &) {
    return random_data(c, RandomSource::Noise2);
}

/* stream: entropy to standard output without end */
int cmd_stream(Context &c, const Args &) {
    FILE *f = c.con.open_stdout_data();
    if (!f) {
        std::fprintf(stderr, "stream needs standard output for the data\n");
        return 1;
    }
    int rc = 0;
    while (!c.stop_requested()) {
        Bytes b;
        const Fetch got = fetch_block(c, RandomSource::Entropy, "stream", "no more data", "stream", b);
        if (got == Fetch::Interrupted) {
            break; /* Ctrl-C ends a stream, that is the normal end */
        }
        if (got == Fetch::Failed) {
            rc = 1;
            break;
        }
        if (std::fwrite(b.data(), 1, b.size(), f) != b.size() || std::fflush(f) != 0) {
            if (errno != EPIPE) {
                std::fprintf(stderr, "stream: cannot write the data: %s\n", std::strerror(errno));
                rc = 1;
            }
            break; /* the reader closed the pipe, that is how a stream ends */
        }
    }
    std::fclose(f);
    return rc;
}

void list_devices_command(Console &con) {
    if (!lookup_supported()) {
        con.say("this system cannot look the device up, give the port with -p\n");
        return;
    }
    const std::vector<UsbDevice> d = tectrosigner::list_devices();
    if (d.empty()) {
        con.say("no TectroSigner PQ device (vendor 0x%04x, product 0x%04x) found\n", kUsbVendorId, kUsbProductId);
    }
    for (const UsbDevice &x : d) {
        con.say("serial %s  port %s", escape_control(x.serial).c_str(),
                x.port.empty() ? "(not attached yet)" : escape_control(x.port).c_str());
        if (x.firmware_known) {
            con.say("  firmware %u.%u  %s", x.firmware_major, x.firmware_minor,
                    x.product.empty() ? "unknown model, it needs a newer version of tsigner" : x.product.c_str());
        }
        con.say("\n");
    }
}

}  // namespace tsigner
