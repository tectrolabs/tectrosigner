/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>

#include "tectrosigner/bytes.h"

namespace tectrosigner {

/** A failure of the port itself: it cannot be opened, a write failed or the device went away. */
class IoError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/**
 * The caller asked to stop (see SerialPort::set_interrupt_check). It is neither a failure of the port nor of the
 * device, so nothing repeats the command. The session cannot be used after it, because a reply may be half read.
 */
class InterruptedError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/**
 * The port is held by another program. A port is opened exclusively, so a second program (or a second open in the
 * same program) gets this error until the first one closes it.
 */
class PortBusyError : public IoError {
public:
    using IoError::IoError;
};

/**
 * A byte pipe to the device. SerialPort is the real one, and tests can implement their own.
 *
 * Thread safety: an implementation is used by one thread at a time. Device and Session do not call it concurrently.
 */
class Transport {
public:
    virtual ~Transport() = default;

    /**
   * Reads up to n bytes.
   *
   * @param buf         where the bytes go, room for n bytes
   * @param n           the number of bytes wanted
   * @param timeout_ms  the longest gap with no data. The read waits that long for the next bytes and ends at the first
   *                    gap. A port may round the value.
   * @return the number of bytes read, fewer than n when a gap ended the read
   * @throws IoError when the port fails
   * @throws InterruptedError when the caller asked to stop
   */
    virtual size_t read(uint8_t *buf, size_t n, int timeout_ms) = 0;

    /**
   * Writes all the bytes.
   *
   * @throws IoError when the write fails or does not finish in time
   * @throws InterruptedError when the caller asked to stop
   */
    virtual void write(ByteView data) = 0;

    /**
   * Drops what the device sends until the line has been quiet for quiet_ms. A line that never goes quiet is a fault:
   * after about 2 seconds or 1 MiB the call gives up.
   *
   * @param quiet_ms  the length of quiet, in milliseconds, that ends the wait
   * @throws IoError when the port fails, or when the device keeps sending
   */
    virtual void discard_input(int quiet_ms) = 0;
};

}  // namespace tectrosigner
