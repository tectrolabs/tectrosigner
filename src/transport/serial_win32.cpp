/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include <windows.h>

#include <algorithm>
#include <chrono>
#include <string>

#include "tectrosigner/serial_port.h"

namespace tectrosigner {
namespace {

constexpr int kInitialTimeoutMs = 300; /* the fast gap, until the caller sets another one */
constexpr DWORD kWriteTimeoutMs = 10000;

std::string last_error_text(DWORD code) {
    char buf[256] = {0};
    DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, buf,
                             sizeof buf - 1, nullptr);
    std::string s(buf, n);
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '.')) {
        s.pop_back();
    }
    return s.empty() ? "error " + std::to_string(code) : s;
}

/* COM5 becomes \\.\COM5, which also works for COM10 and above. */
std::string device_path(const std::string &port) {
    if (port.compare(0, 4, "\\\\.\\") == 0) {
        return port;
    }
    return "\\\\.\\" + port;
}

/* A read ends when all the bytes are there or the timeout is over. Zero would mean no timeout, so the least is 1 ms. */
bool apply_timeout(HANDLE h, int read_ms, DWORD write_ms = kWriteTimeoutMs) {
    COMMTIMEOUTS t = {};
    t.ReadIntervalTimeout = 0;
    t.ReadTotalTimeoutMultiplier = 0;
    t.ReadTotalTimeoutConstant = static_cast<DWORD>(std::max(read_ms, 1));
    t.WriteTotalTimeoutMultiplier = 0;
    t.WriteTotalTimeoutConstant = write_ms;
    return SetCommTimeouts(h, &t) != 0;
}

/* Owns a handle until release(), so every failing step closes the port. */
class Handle {
public:
    explicit Handle(HANDLE h) : h_(h) {}

    ~Handle() {
        if (h_ != INVALID_HANDLE_VALUE) {
            CloseHandle(h_);
        }
    }

    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;

    HANDLE get() const { return h_; }

    HANDLE release() {
        const HANDLE h = h_;
        h_ = INVALID_HANDLE_VALUE;
        return h;
    }

private:
    HANDLE h_;
};

/* Lock: a COM port is opened without sharing, so a port that another program holds gives one of the two errors. */
HANDLE open_device(const std::string &path) {
    HANDLE h = CreateFileA(device_path(path).c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION) {
            throw PortBusyError("cannot open " + path +
                                ": the port is busy (another program is using the device) or access is denied");
        }
        throw IoError("cannot open " + path + ": " + last_error_text(err));
    }
    return h;
}

/* Validate: only a look at the settings, to refuse a handle that is not a serial port. They are not changed. */
void require_serial_port(HANDLE h, const std::string &path) {
    DCB dcb = {};
    dcb.DCBlength = sizeof dcb;
    if (!GetCommState(h, &dcb)) {
        throw IoError(path + " is not a serial port");
    }
}

/* Configure: set the first read timeout and drop old data. */
void configure_port(HANDLE h, const std::string &path) {
    if (!apply_timeout(h, kInitialTimeoutMs)) {
        throw IoError("cannot set up " + path + ": " + last_error_text(GetLastError()));
    }
    PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR);
}

}  // namespace

std::unique_ptr<SerialPort> SerialPort::open(const std::string &path) {
    Handle h(open_device(path));
    require_serial_port(h.get(), path);
    configure_port(h.get(), path);

    std::unique_ptr<SerialPort> port(new SerialPort(path, reinterpret_cast<intptr_t>(h.release())));
    port->timeout_key_ = kInitialTimeoutMs;
    return port;
}

SerialPort::~SerialPort() {
    if (fd_ != -1) {
        CloseHandle(reinterpret_cast<HANDLE>(fd_));
    }
}

void SerialPort::set_connection_timeout(int milliseconds) {
    const int ms = std::max(milliseconds, 1);
    if (ms == timeout_key_) {
        return;
    }
    if (!apply_timeout(reinterpret_cast<HANDLE>(fd_), ms)) {
        throw IoError(path_ + ": cannot set the timeout: " + last_error_text(GetLastError()));
    }
    timeout_key_ = ms;
}

/* Reads until n bytes are there or no byte came for timeout_ms. With an interrupt check, the wait is cut into slices of
 * 100 ms and the check is asked between them. */
size_t SerialPort::read(uint8_t *buf, size_t n, int timeout_ms) {
    HANDLE h = reinterpret_cast<HANDLE>(fd_);
    const int slice = std::max(interrupt_ ? std::min(timeout_ms, 100) : timeout_ms, 1);
    set_connection_timeout(slice);
    size_t got = 0;
    long waited = 0;
    while (got < n) {
        if (interrupt_ && interrupt_()) {
            throw InterruptedError("interrupted");
        }
        DWORD r = 0;
        DWORD want = static_cast<DWORD>(std::min<size_t>(n - got, 1 << 20));
        if (!ReadFile(h, buf + got, want, &r, nullptr)) {
            throw IoError(path_ + ": read failed: " + last_error_text(GetLastError()));
        }
        if (r == 0) {
            waited += slice;
            if (waited >= timeout_ms) {
                break;
            }
            continue;
        }
        got += r;
        waited = 0;
    }
    return got;
}

void SerialPort::write(ByteView data) {
    if (interrupt_ && interrupt_()) {
        throw InterruptedError("interrupted");
    }
    HANDLE h = reinterpret_cast<HANDLE>(fd_);
    /* With an interrupt check, a write waits in slices of 100 ms (10 s in all), asking the check between them. */
    const bool sliced = static_cast<bool>(interrupt_);
    if (sliced) {
        apply_timeout(h, std::max(timeout_key_, 1), 100);
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kWriteTimeoutMs);
    size_t put = 0;
    try {
        while (put < data.size()) {
            if (sliced && interrupt_()) {
                throw InterruptedError("interrupted");
            }
            DWORD w = 0;
            DWORD want = static_cast<DWORD>(std::min<size_t>(data.size() - put, 1 << 16));
            if (!WriteFile(h, data.data() + put, want, &w, nullptr)) {
                throw IoError(path_ + ": write failed: " + last_error_text(GetLastError()));
            }
            if (w == 0 && (!sliced || std::chrono::steady_clock::now() > deadline)) {
                throw IoError(path_ + ": write timeout");
            }
            put += w;
        }
    } catch (...) {
        if (sliced) {
            apply_timeout(h, std::max(timeout_key_, 1));
        }
        throw;
    }
    if (sliced) {
        apply_timeout(h, std::max(timeout_key_, 1));
    }
}

void SerialPort::discard_input(int quiet_ms) {
    /* A device that never stops sending would keep this loop going for ever, so it is capped by time and by bytes. */
    constexpr auto kLongest = std::chrono::milliseconds(2000);
    constexpr size_t kMostBytes = 1 << 20;
    const auto start = std::chrono::steady_clock::now();
    size_t total = 0;
    uint8_t junk[256];
    while (read(junk, sizeof junk, quiet_ms) == sizeof junk) {
        total += sizeof junk;
        if (total >= kMostBytes || std::chrono::steady_clock::now() - start >= kLongest) {
            throw IoError(path() + ": the device keeps sending data, the receiver cannot be cleared");
        }
    }
}

}  // namespace tectrosigner
