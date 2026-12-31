/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "tectrosigner/transport.h"

namespace tectrosigner {

/**
 * A serial port of the system: a device file on macOS, Linux and FreeBSD, a COM port on Windows. The port is opened
 * exclusively, bytes pass unchanged, and the speed and the modem lines stay as the system sets them. The port is
 * closed when the object is destroyed.
 *
 * Thread safety: one thread at a time. Set the interrupt check before the port is used.
 */
class SerialPort : public Transport {
public:
    /**
   * Opens the port.
   *
   * @param path  the device file (`/dev/cu.usbmodem2101`) or the COM port (`COM5`)
   * @return the open port
   * @throws PortBusyError when another program holds the port
   * @throws IoError when it cannot be opened, with a message that names the port and the reason
   */
    static std::unique_ptr<SerialPort> open(const std::string &path);

    ~SerialPort() override;
    SerialPort(const SerialPort &) = delete;
    SerialPort &operator=(const SerialPort &) = delete;

    /**
   * Sets a function that tells the port to give up. With one set, every wait of read() and write() is cut into slices
   * of 100 ms, and the function is asked between them. When it returns true the call throws InterruptedError, so a
   * signal handler that sets a flag can stop a read within about 100 ms.
   */
    void set_interrupt_check(std::function<bool()> check) { interrupt_ = std::move(check); }

    /** Reads until n bytes are there or a gap of timeout_ms with no data ends the read. See Transport::read. */
    size_t read(uint8_t *buf, size_t n, int timeout_ms) override;
    void write(ByteView data) override;
    void discard_input(int quiet_ms) override;

    /** The path that was opened. */
    const std::string &path() const { return path_; }

private:
    /* read() sets it from its own timeout: a gap and not a total, in tenths of a second (100 to 25,500 ms) on Unix. */
    void set_connection_timeout(int milliseconds);

    /* The file descriptor on POSIX systems, the HANDLE on Windows (-1 when closed). */
    SerialPort(std::string path, intptr_t fd) : path_(std::move(path)), fd_(fd) {}

    std::string path_;
    intptr_t fd_;
    long owner_pid_ = 0; /* the process that opened the port, a forked child must not release the lock of its parent */
    std::function<bool()> interrupt_;
    int timeout_key_ = -1; /* the timeout that is set now (tenths of a second, or milliseconds on Windows) */
};

}  // namespace tectrosigner
