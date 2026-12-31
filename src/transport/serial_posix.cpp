/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include <fcntl.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <string>

#include "tectrosigner/serial_port.h"

namespace tectrosigner {
namespace {

using Clock = std::chrono::steady_clock;

constexpr int kInitialTimeoutMs = 300; /* the fast gap, until the caller sets another one */
constexpr int kMaxTicks = 255;         /* VTIME is one byte, in tenths of a second */
constexpr int kMaxEintr = 100;

/* VTIME counts tenths of a second. A timeout is rounded up to the next tenth, at least one. */
int ticks_for(int ms) {
    if (ms <= 0) {
        return 1;
    }
    const long t = (static_cast<long>(ms) + 99) / 100;
    return t > kMaxTicks ? kMaxTicks : static_cast<int>(t);
}

/* The port must pass the bytes unchanged: no echo, line editing, signals, CR/NL translation or flow control by
 * characters. The speed and the control flags are left as they are. */
void make_binary(struct termios &t) {
    t.c_lflag &= ~static_cast<tcflag_t>(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    t.c_iflag &= ~static_cast<tcflag_t>(INLCR | IGNCR | ICRNL | IXON | IXOFF);
    t.c_oflag &= ~static_cast<tcflag_t>(ONLCR | OCRNL);
}

/* Owns a file descriptor until release(), so every failing step closes the port. */
class Descriptor {
public:
    explicit Descriptor(int fd) : fd_(fd) {}

    ~Descriptor() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }

    Descriptor(const Descriptor &) = delete;
    Descriptor &operator=(const Descriptor &) = delete;

    int get() const { return fd_; }

    int release() {
        const int fd = fd_;
        fd_ = -1;
        return fd;
    }

private:
    int fd_;
};

std::string busy_message(const std::string &path) {
    return "cannot open " + path + ": the port is busy (another program is using the device)";
}

int open_device(const std::string &path) {
    const int fd = ::open(path.c_str(), O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == EBUSY) {
            throw PortBusyError(busy_message(path));
        }
        throw IoError("cannot open " + path + ": " + std::strerror(errno));
    }
    return fd;
}

/* Validate: the file must be a terminal, so a regular file or another device is refused. */
void require_serial_port(int fd, const std::string &path) {
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode) || !isatty(fd)) {
        throw IoError(path + " is not a serial port");
    }
}

/* Lock: take the port for this program. The lock ends when the descriptor is closed. */
void lock_port(int fd, const std::string &path) {
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
        return;
    }
    const int err = errno;
    if (err == EWOULDBLOCK || err == EAGAIN) {
        throw PortBusyError(busy_message(path));
    }
    throw IoError("cannot lock " + path + ": " + std::strerror(err));
}

/* Configure: drop old data, pass bytes unchanged and set the first read timeout. Returns the timeout in ticks. */
int configure_port(int fd, const std::string &path) {
    tcflush(fd, TCIOFLUSH);
    struct termios t;
    if (tcgetattr(fd, &t) != 0) {
        throw IoError("cannot read the settings of " + path + ": " + std::strerror(errno));
    }
    make_binary(t);
#ifdef __FreeBSD__
    /* The device ignores the baud rate, but FreeBSD sizes the input queue of a terminal from it (a fifth of a second of
   * data, 64 KB at most) and drops what does not fit. The default 9600 baud gives a queue of about 2 KB, which a reply
   * overflows, so the frame does not open and the command is repeated. The highest speed gives the full queue. */
    cfsetspeed(&t, B921600);
#endif
    const int ticks = ticks_for(kInitialTimeoutMs);
    t.c_cc[VMIN] = 0;
    t.c_cc[VTIME] = static_cast<cc_t>(ticks);
    if (tcsetattr(fd, TCSANOW, &t) != 0) {
        throw IoError("cannot set up " + path + ": " + std::strerror(errno));
    }
    return ticks;
}

/* Every later open of the device fails (except for root). FreeBSD has the lock only. */
void make_exclusive(int fd, const std::string &path) {
#ifndef __FreeBSD__
    if (ioctl(fd, TIOCEXCL) != 0) {
        throw IoError("cannot get exclusive access to " + path + ": " + std::strerror(errno));
    }
#else
    (void)fd;
    (void)path;
#endif
}

/* Ends a call that an interrupt check stopped. What is still queued for the device will never be sent, and close()
 * would wait for it to drain (a second on FreeBSD, much longer on a real port on some systems), so it is dropped
 * first. A normal close does not drop anything. */
[[noreturn]] void throw_interrupted(int fd) {
    tcflush(fd, TCOFLUSH);
    throw InterruptedError("interrupted");
}

}  // namespace

std::unique_ptr<SerialPort> SerialPort::open(const std::string &path) {
    Descriptor fd(open_device(path));
    require_serial_port(fd.get(), path);
    lock_port(fd.get(), path);
    const int ticks = configure_port(fd.get(), path);
    make_exclusive(fd.get(), path);

    std::unique_ptr<SerialPort> port(new SerialPort(path, static_cast<intptr_t>(fd.release())));
    port->timeout_key_ = ticks;
    port->owner_pid_ = static_cast<long>(getpid());
    return port;
}

SerialPort::~SerialPort() {
    if (fd_ >= 0) {
        if (owner_pid_ != static_cast<long>(getpid())) {
            /* A forked child shares the open file description of its parent. The lock, the exclusive mode and the
             * device belong to the parent, and ending them here would free the port under the parent's feet. Only this
             * process's own copy of the descriptor is closed, which changes nothing for the parent. */
            ::close(static_cast<int>(fd_));
            return;
        }
#ifndef __FreeBSD__
        /* End the exclusive mode first: a terminal that outlives the close (a pseudo terminal) would stay exclusive. */
        ioctl(static_cast<int>(fd_), TIOCNXCL);
#endif
        flock(static_cast<int>(fd_), LOCK_UN);
        ::close(static_cast<int>(fd_));
    }
}

void SerialPort::set_connection_timeout(int milliseconds) {
    const int ticks = ticks_for(milliseconds);
    if (ticks == timeout_key_) {
        return;
    }
    struct termios t;
    if (tcgetattr(static_cast<int>(fd_), &t) != 0) {
        throw IoError(path_ + ": cannot read the settings: " + std::strerror(errno));
    }
    t.c_cc[VMIN] = 0;
    t.c_cc[VTIME] = static_cast<cc_t>(ticks);
    if (tcsetattr(static_cast<int>(fd_), TCSANOW, &t) != 0) {
        throw IoError(path_ + ": cannot set the timeout: " + std::strerror(errno));
    }
    timeout_key_ = ticks;
}

/* Reads until n bytes are there or no byte came for timeout_ms. A long wait is cut into slices (the longest VTIME, or
 * 100 ms with an interrupt check), and a read that returns at once with no data means the other end is closed. */
size_t SerialPort::read(uint8_t *buf, size_t n, int timeout_ms) {
    const int cap = interrupt_ ? 100 : kMaxTicks * 100;
    const int slice_ms = timeout_ms < 0 ? 0 : (timeout_ms > cap ? cap : timeout_ms);
    set_connection_timeout(slice_ms);
    const int slice = ticks_for(slice_ms) * 100; /* what the port really waits */
    size_t got = 0;
    int attempts = 0;
    long waited = 0;
    while (got < n) {
        if (interrupt_ && interrupt_()) {
            throw_interrupted(static_cast<int>(fd_));
        }
        const auto t0 = Clock::now();
        const ssize_t r = ::read(static_cast<int>(fd_), buf + got, n - got);
        if (r < 0) {
            if (errno == EINTR && ++attempts < kMaxEintr) {
                continue;
            }
            throw IoError(path_ + ": read failed: " + std::strerror(errno));
        }
        if (r == 0) {
            const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
            if (took < slice / 2) {
                break; /* it came back at once, the other end is closed */
            }
            waited += slice;
            if (waited >= timeout_ms) {
                break;
            }
            continue;
        }
        got += static_cast<size_t>(r);
        waited = 0;
    }
    return got;
}

void SerialPort::write(ByteView data) {
    if (interrupt_ && interrupt_()) {
        throw_interrupted(static_cast<int>(fd_));
    }
    size_t put = 0;
    int attempts = 0;
    while (put < data.size()) {
        if (interrupt_ && interrupt_()) {
            throw_interrupted(static_cast<int>(fd_)); /* a signal that interrupts a blocked write ends up here */
        }
        const ssize_t r = ::write(static_cast<int>(fd_), data.data() + put, data.size() - put);
        if (r > 0) {
            put += static_cast<size_t>(r);
            continue;
        }
        if (r < 0 && errno == EINTR && ++attempts < kMaxEintr) {
            continue;
        }
        throw IoError(path_ + ": write failed" + (r < 0 ? std::string(": ") + std::strerror(errno) : std::string()));
    }
    (void)fsync(static_cast<int>(fd_));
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
