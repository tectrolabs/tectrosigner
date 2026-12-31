/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include <fcntl.h>
#include <stdlib.h>
#include <termios.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <string>
#include <thread>

#include "keys.h"
#include "support.h"
#include "tectrosigner/serial_port.h"

using namespace tectrosigner;
using namespace tstest;

/* A pseudo terminal: the master end plays the device and the slave end is the port. */
struct Pty {
    int master = -1;
    std::string slave;

    Pty() {
        master = posix_openpt(O_RDWR | O_NOCTTY);
        if (master < 0 || grantpt(master) != 0 || unlockpt(master) != 0) {
            return;
        }
        const char *n = ptsname(master);
        if (n) {
            slave = n;
        }
    }

    ~Pty() {
        if (master >= 0) {
            close(master);
        }
    }

    bool ok() const { return master >= 0 && !slave.empty(); }

    void send(const void *p, size_t n) {
        if (::write(master, p, n) != static_cast<ssize_t>(n)) {
            std::fprintf(stderr, "master write failed\n");
        }
    }

    size_t take(uint8_t *p, size_t n) {
        ssize_t r = ::read(master, p, n);
        return r > 0 ? static_cast<size_t>(r) : 0;
    }
};

static long long ms_since(std::chrono::steady_clock::time_point t) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t).count();
}

static void test_open_errors() {
    bool threw = false;
    std::string msg;
    try {
        SerialPort::open("/dev/does-not-exist-ts");
    } catch (const IoError &e) {
        threw = true;
        msg = e.what();
    }
    check(threw && msg.find("cannot open /dev/does-not-exist-ts") == 0, "a missing port gives a clear error");

    threw = false;
    msg.clear();
    try {
        SerialPort::open("/dev/null");
    } catch (const IoError &e) {
        threw = true;
        msg = e.what();
    }
    check(threw && msg.find("is not a serial port") != std::string::npos, "a file that is no port is refused");
}

static void test_exclusive_open() {
    Pty pty;
    if (!pty.ok()) {
        check(false, "pseudo terminal");
        return;
    }
    std::unique_ptr<SerialPort> first = SerialPort::open(pty.slave);
    check(first != nullptr, "the first open works");
    bool busy = false;
    std::string msg;
    try {
        SerialPort::open(pty.slave);
    } catch (const PortBusyError &e) {
        busy = true;
        msg = e.what();
    } catch (const IoError &) {
    }
    check(busy, "a second open of a port that is held gives PortBusyError");
    check(msg.find("the port is busy") != std::string::npos && msg.find(pty.slave) != std::string::npos,
          "the message says that the port is busy and names it");
    first.reset();
    std::unique_ptr<SerialPort> again;
    try {
        again = SerialPort::open(pty.slave);
    } catch (const IoError &e) {
        std::fprintf(stderr, "%s\n", e.what());
    }
    check(again != nullptr, "the port can be opened again after it was closed");
}

/* A forked child that drops its copy of the port (as the PKCS#11 module does with the module of its parent) must not
 * release the lock and the exclusive mode that the parent holds. */
static void test_fork_keeps_the_lock(bool child_destroys) {
    Pty pty;
    if (!pty.ok()) {
        check(false, "pseudo terminal");
        return;
    }
    std::unique_ptr<SerialPort> port = SerialPort::open(pty.slave);
    const pid_t pid = fork();
    if (pid == 0) {
        if (child_destroys) {
            port.reset();
        }
        _exit(0);
    }
    int wstatus = 0;
    waitpid(pid, &wstatus, 0);
    check(pid > 0 && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0, "the forked child ended");
    bool busy = false;
    try {
        SerialPort::open(pty.slave);
    } catch (const PortBusyError &) {
        busy = true;
    } catch (const IoError &) {
    }
    check(busy, child_destroys ? "after a forked child dropped its copy the port is still held by the parent"
                               : "after a forked child ended the port is still held by the parent");
    port.reset();
    std::unique_ptr<SerialPort> again;
    try {
        again = SerialPort::open(pty.slave);
    } catch (const IoError &) {
    }
    check(again != nullptr, "the parent can still release the port itself");
}

/* A device that never stops sending must not hold discard_input for ever. */
static void test_discard_input_is_capped() {
    Pty pty;
    if (!pty.ok()) {
        check(false, "pseudo terminal");
        return;
    }
    std::unique_ptr<SerialPort> port = SerialPort::open(pty.slave);
    std::atomic<bool> stop{false};
    std::thread flood([&] {
        uint8_t block[512];
        std::fill(block, block + sizeof block, 0x55);
        while (!stop) {
            pty.send(block, sizeof block);
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    });
    const auto t0 = std::chrono::steady_clock::now();
    bool threw = false;
    std::string msg;
    try {
        port->discard_input(100);
    } catch (const IoError &e) {
        threw = true;
        msg = e.what();
    }
    const long long took = ms_since(t0);
    stop = true;
    flood.join();
    check(threw && msg.find("keeps sending") != std::string::npos,
          "discard_input gives up on a device that keeps sending and says so");
    check(took >= 1500 && took < 6000, "and it does so after about 2 seconds");
}

/* Bytes that come in two pieces are read as one block. */
static void read_in_pieces(Pty &pty, SerialPort *sp) {
    const uint8_t part1[] = {1, 2, 3, 4, 5};
    pty.send(part1, sizeof part1);
    std::thread later([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(60));
        const uint8_t part2[] = {6, 7, 8};
        pty.send(part2, sizeof part2);
    });
    uint8_t buf[8] = {0};
    size_t n = sp->read(buf, 8, 2000);
    later.join();
    check(n == 8 && buf[0] == 1 && buf[4] == 5 && buf[7] == 8, "read waits for all the bytes of a block");
}

/* A timeout returns what came, and the wait is rounded up to a tenth of a second. */
static void read_with_timeouts(Pty &pty, SerialPort *sp) {
    uint8_t buf[8] = {0};
    size_t n = 0;
    const uint8_t two[] = {9, 10};
    pty.send(two, 2);
    auto t0 = std::chrono::steady_clock::now();
    n = sp->read(buf, 8, 150);
    long long took = ms_since(t0);
    check(n == 2 && buf[0] == 9 && buf[1] == 10, "a short read returns the bytes that came");
    check(took >= 190 && took < 1000, "the timeout is rounded up to the next tenth of a second (150 ms gives 200 ms)");

    t0 = std::chrono::steady_clock::now();
    n = sp->read(buf, 8, 300);
    took = ms_since(t0);
    check(n == 0 && took >= 290 && took < 1000, "a gap of 300 ms ends the read with no bytes");
}

/* The timeout is a gap and not a total, and a zero timeout still waits a little. */
static void read_with_gaps(Pty &pty, SerialPort *sp) {
    uint8_t buf[8] = {0};
    size_t n = 0;
    std::chrono::steady_clock::time_point t0;
    long long took = 0;
    std::thread trickle([&] {
        for (uint8_t b = 20; b < 25; b++) {
            std::this_thread::sleep_for(std::chrono::milliseconds(120));
            pty.send(&b, 1);
        }
    });
    t0 = std::chrono::steady_clock::now();
    n = sp->read(buf, 5, 300);
    took = ms_since(t0);
    trickle.join();
    check(n == 5 && buf[0] == 20 && buf[4] == 24, "a read goes on while the gaps are shorter than the timeout");
    check(took >= 550, "the read lasted longer than one timeout");

    /* a gap that is longer than the timeout ends the read with the bytes so far */
    std::thread stall([&] {
        const uint8_t a[] = {30, 31};
        pty.send(a, 2);
        std::this_thread::sleep_for(std::chrono::milliseconds(700));
        const uint8_t b[] = {32};
        pty.send(b, 1);
    });
    n = sp->read(buf, 3, 300);
    check(n == 2, "a gap longer than the timeout ends the read with the bytes that came");
    stall.join();
    n = sp->read(buf, 4, 300);
    check(n == 1 && buf[0] == 32, "the late byte is still there for the next read");

    t0 = std::chrono::steady_clock::now();
    n = sp->read(buf, 4, 0);
    took = ms_since(t0);
    check(n == 0 && took >= 90 && took < 600, "a zero timeout waits one tenth of a second at the least");
}

/* The settings: bytes pass as they are, and the wait is VTIME with VMIN 0. */
/* The VTIME that the port sets while a read waits. A byte from the other end ends the read. */
static int vtime_during_read(Pty &pty, SerialPort *sp, int timeout_ms) {
    std::thread reader([&] {
        uint8_t b;
        sp->read(&b, 1, timeout_ms);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    struct termios t;
    const int vtime = tcgetattr(pty.master, &t) == 0 ? t.c_cc[VTIME] : -1;
    const uint8_t one = 1;
    if (write(pty.master, &one, 1) != 1) {
        std::fprintf(stderr, "cannot write to the pty\n");
    }
    reader.join();
    return vtime;
}

static void check_port_settings(Pty &pty, SerialPort *sp) {
    {
        const int vtime_4000 = vtime_during_read(pty, sp, 4000);
        int fd = open(pty.slave.c_str(), O_RDWR | O_NOCTTY | O_CLOEXEC);
        struct termios t;
        bool got_t = false;
        if (fd >= 0) {
            got_t = tcgetattr(fd, &t) == 0;
            close(fd);
        }
        /* the second open of the port fails (it is held), so the settings are read through the master end instead */
        if (!got_t) {
            got_t = tcgetattr(pty.master, &t) == 0;
        }
        check(got_t, "the settings can be read");
        if (got_t) {
            check(!(t.c_lflag & (ECHO | ICANON | ISIG | IEXTEN)), "no echo, no line mode, no signals");
            check(!(t.c_iflag & (INLCR | IGNCR | ICRNL | IXON | IXOFF)),
                  "no translation of CR and NL, no flow control by characters");
            check(!(t.c_oflag & (ONLCR | OCRNL)), "no translation of the output");
            check(t.c_cc[VMIN] == 0 && vtime_4000 == 40, "VMIN is 0 and 4000 ms is VTIME 40");
            check(vtime_during_read(pty, sp, 300) == 3, "300 ms is VTIME 3");
            check(vtime_during_read(pty, sp, 90000) == 255, "a longer timeout is cut to the highest VTIME");
        }
    }
}

/* Host to device: a block larger than the pipe arrives complete and in order. */
static void write_large_block(Pty &pty, SerialPort *sp) {
    Bytes out(20000);
    for (size_t i = 0; i < out.size(); i++) {
        out[i] = static_cast<uint8_t>(i * 31 + 7);
    }
    Bytes got;
    std::thread drain([&] {
        uint8_t tmp[4096];
        auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (got.size() < out.size() && std::chrono::steady_clock::now() < end) {
            size_t k = pty.take(tmp, sizeof tmp);
            got.insert(got.end(), tmp, tmp + k);
        }
    });
    bool ok = true;
    try {
        sp->write(out);
    } catch (const IoError &e) {
        ok = false;
        std::fprintf(stderr, "%s\n", e.what());
    }
    drain.join();
    check(ok && got == out, "a 20000 byte write arrives complete and in order");
}

/* discard_input drops pending data and returns after the line was quiet. */
static void discard_pending(Pty &pty, SerialPort *sp) {
    uint8_t buf[8] = {0};
    size_t n = 0;
    std::chrono::steady_clock::time_point t0;
    uint8_t junk[300];
    for (size_t i = 0; i < sizeof junk; i++) {
        junk[i] = static_cast<uint8_t>(i);
    }
    pty.send(junk, sizeof junk);
    t0 = std::chrono::steady_clock::now();
    sp->discard_input(50);
    check(ms_since(t0) < 2000 && ms_since(t0) >= 90, "discard_input returns after one quiet tenth of a second");
    n = sp->read(buf, 1, 100);
    check(n == 0, "nothing is left after discard_input");
}

/* The device goes away: a read must end quickly, with an error or with no data, and never hang. */
static void read_after_device_gone(Pty &pty, SerialPort *sp) {
    uint8_t buf[8] = {0};
    std::chrono::steady_clock::time_point t0;
    pty.send("x", 1);
    close(pty.master);
    pty.master = -1;
    t0 = std::chrono::steady_clock::now();
    try {
        for (int i = 0; i < 5; i++) {
            sp->read(buf, 8, 100);
        }
    } catch (const IoError &) {
    }
    check(ms_since(t0) < 3000, "reads end in time after the device end is closed");
}

static void test_io() {
    Pty pty;
    if (!pty.ok()) {
        check(false, "pseudo terminal");
        return;
    }
    std::unique_ptr<SerialPort> sp;
    try {
        sp = SerialPort::open(pty.slave);
    } catch (const IoError &e) {
        std::fprintf(stderr, "%s\n", e.what());
    }
    check(sp != nullptr, "open a port");
    if (!sp) {
        return;
    }
    check(sp->path() == pty.slave, "path is kept");

    read_in_pieces(pty, sp.get());
    read_with_timeouts(pty, sp.get());
    read_with_gaps(pty, sp.get());
    check_port_settings(pty, sp.get());
    write_large_block(pty, sp.get());
    discard_pending(pty, sp.get());
    read_after_device_gone(pty, sp.get());
}

/* Ctrl-C: a read that is blocked in the port ends within about 100 ms of the flag, whatever its timeout */
/* a read with a long timeout and no data ends at the flag */
static void test_interrupt_ends_a_read(Pty &, SerialPort *sp, std::atomic<bool> &stop) {
    uint8_t buf[16];
    std::thread setter([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(350));
        stop = true;
    });
    auto t0 = std::chrono::steady_clock::now();
    bool interrupted = false;
    try {
        sp->read(buf, 8, 20000);
    } catch (const InterruptedError &) {
        interrupted = true;
    }
    long long took = ms_since(t0);
    setter.join();
    check(interrupted, "a read that waits for 20 s ends with InterruptedError at the flag");
    check(took >= 300 && took < 700, "and it ends within about 100 ms of the flag");
    check(!(interrupted && std::string(InterruptedError("x").what()).empty()), "the error has a text");
}

/* the flag is looked at before a read and before a write, and discard_input ends too */
static void test_interrupt_checked_first(Pty &, SerialPort *sp, std::atomic<bool> &) {
    uint8_t buf[16];
    bool a = false, b = false, c = false;
    try {
        sp->read(buf, 1, 5000);
    } catch (const InterruptedError &) {
        a = true;
    }
    try {
        sp->write(ByteView(buf, 1));
    } catch (const InterruptedError &) {
        b = true;
    }
    try {
        sp->discard_input(300);
    } catch (const InterruptedError &) {
        c = true;
    }
    check(a && b && c, "read, write and discard_input stop at once when the flag is set");
}

/* a flag that is not set changes nothing: data comes, a gap ends the read, and a long wait is cut into slices */
static void test_interrupt_flag_not_set(Pty &pty, SerialPort *sp, std::atomic<bool> &stop) {
    uint8_t buf[16];
    stop = false;
    const uint8_t two[] = {1, 2};
    pty.send(two, 2);
    size_t n = sp->read(buf, 8, 300);
    check(n == 2, "with a check that says no, a short read returns the bytes that came");
    auto t0 = std::chrono::steady_clock::now();
    n = sp->read(buf, 8, 1000);
    const long long took = ms_since(t0);
    check(n == 0 && took >= 950 && took < 1500, "with a check that says no, a gap of 1000 ms still takes 1000 ms");
    std::thread late([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(450));
        const uint8_t b9[] = {9};
        pty.send(b9, 1);
    });
    n = sp->read(buf, 1, 2000);
    late.join();
    check(n == 1 && buf[0] == 9, "a byte that comes after several slices is read");
}

static void test_interrupt() {
    Pty pty;
    if (!pty.ok()) {
        check(false, "pseudo terminal");
        return;
    }
    std::unique_ptr<SerialPort> sp = SerialPort::open(pty.slave);
    std::atomic<bool> stop(false);
    sp->set_interrupt_check([&] { return stop.load(); });
    uint8_t buf[16];
    test_interrupt_ends_a_read(pty, sp.get(), stop);
    test_interrupt_checked_first(pty, sp.get(), stop);
    test_interrupt_flag_not_set(pty, sp.get(), stop);
}

int main() {
    test_interrupt();
    test_open_errors();
    test_exclusive_open();
    test_fork_keeps_the_lock(true);
    test_fork_keeps_the_lock(false);
    test_discard_input_is_capped();
    test_io();
    return summary("transport");
}
