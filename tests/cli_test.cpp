/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include <fcntl.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <unistd.h>

#include <chrono>
#include <thread>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>

#include "commands.h"
#include "console.h"
#include "fake_device.h"
#include "keys.h"
#include "options.h"
#include "terminal.h"
#include "support.h"
#include "tectrosigner/device.h"
#include "tectrosigner/verify.h"

using namespace tectrosigner;
using namespace tsigner;
using tectrosigner_test::FakeDevice;
using namespace tstest;

static bool has(const std::string &hay, const std::string &needle) {
    return hay.find(needle) != std::string::npos;
}

struct Result {
    int rc = 0;
    std::string out, err;
};

static std::string g_dir;

static void write_private(const std::string &path, const std::string &text, mode_t mode = 0600) {
    unlink(path.c_str());
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd >= 0) {
        if (write(fd, text.data(), text.size()) < 0) {
            std::fprintf(stderr, "write failed\n");
        }
        close(fd);
    }
    chmod(path.c_str(), mode);
}

struct Rig {
    Key key;
    PublicKeyFile pub;
    FakeDevice fake;
    std::unique_ptr<Device> dev;

    Rig() : key(new_kem_key()), pub(public_key_file(key.get())), fake(key.get(), pub), dev(Device::open(fake, pub)) {
        RetryPolicy fast;
        fast.settle_ms = 0;
        dev->set_retry_policy(fast);
    }

    /* tsigner with these words after the program name. The first words are options, then the command. */
    Result run(std::vector<std::string> words, std::function<bool()> stop = nullptr, Console *console = nullptr) {
        std::vector<const char *> argv = {"tsigner"};
        for (auto &w : words) {
            argv.push_back(w.c_str());
        }
        Parsed p = parse_options(static_cast<int>(argv.size()), argv.data());
        Result r;
        if (p.exit_code != 0) {
            r.rc = p.exit_code;
            return r;
        }
        FILE *msg = tmpfile();
        FILE *errf = tmpfile();
        Console local;
        Console &con = console ? *console : local;
        con.set_messages(p.opt.quiet ? nullptr : msg); /* -q: the messages go nowhere, as Console::divert(true) does */
        std::fflush(stderr);
        int saved = dup(2);
        dup2(fileno(errf), 2);
        const std::string cmd = p.rest[0];
        std::vector<std::string> extra(p.rest.begin() + 1, p.rest.end());
        prepare_device(*dev, p.opt);
        Context ctx{con, p.opt, pub, *dev};
        if (stop) {
            ctx.stop_requested = stop;
        }
        r.rc = check_command_line(p.opt, cmd, extra);
        if (r.rc == 0) {
            r.rc = run_command(ctx, cmd, extra);
        }
        std::fflush(stderr);
        dup2(saved, 2);
        close(saved);
        r.out = slurp(msg);
        r.err = slurp(errf);
        std::fclose(msg);
        std::fclose(errf);
        return r;
    }
};

static const std::string kUser = "user-pin-1234", kAdmin = "admin-pin-5678", kReset = "reset-code-9012";

static std::string three() {
    return kUser + "\n" + kAdmin + "\n" + kReset + "\n";
}

/* Runs tsigner with the secrets coming from a pipe (-f -) that delivers the data in small pieces, as a program or a
 * shell may do. */
static Result run_with_pipe(Rig &r, const std::vector<std::string> &pieces, std::vector<std::string> words) {
    int fds[2];
    if (pipe(fds) != 0) {
        check(false, "pipe");
        return Result();
    }
    auto old_sigpipe = std::signal(SIGPIPE, SIG_IGN); /* tsigner may stop reading before the writer is done */
    std::thread writer([&] {
        for (const std::string &piece : pieces) {
            if (::write(fds[1], piece.data(), piece.size()) < 0) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(60));
        }
        close(fds[1]);
    });
    const int saved_in = dup(0);
    dup2(fds[0], 0);
    close(fds[0]);
    Result x = r.run(std::move(words));
    dup2(saved_in, 0);
    close(saved_in);
    writer.join();
    std::signal(SIGPIPE, old_sigpipe);
    return x;
}

/* tsigner switches core dumps off before it does anything else. */
static void test_core_dumps_are_off() {
    const pid_t pid = fork();
    if (pid == 0) {
        struct rlimit big;
        big.rlim_cur = big.rlim_max = 1 << 20;
        setrlimit(RLIMIT_CORE, &big);
        disable_core_dumps();
        struct rlimit now;
        bool ok = getrlimit(RLIMIT_CORE, &now) == 0 && now.rlim_cur == 0 && now.rlim_max == 0;
#ifdef __linux__
        ok = ok && prctl(PR_GET_DUMPABLE) == 0;
#endif
        _exit(ok ? 0 : 1);
    }
    int wstatus = 0;
    waitpid(pid, &wstatus, 0);
    check(pid > 0 && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
          "disable_core_dumps sets the core limit to 0 (and the process is not dumpable on Linux)");
}

/* A PIN file that arrives in pieces is read to its end. A piece must never become a PIN, and a file of the wrong size
 * is refused. */
static void test_secrets_from_a_pipe() {
    Rig r;
    const std::string all = three();
    std::vector<std::string> pieces;
    for (size_t i = 0; i < all.size(); i += 7) {
        pieces.push_back(all.substr(i, 7));
    }
    Result x = run_with_pipe(r, pieces, {"-f", "-", "init"});
    check(x.rc == 0 && r.fake.state == 1, "init with the three secrets from a pipe that gives 7 bytes at a time");
    const std::string sf = g_dir + "/pipe-secrets.txt";
    write_private(sf, three());
    x = r.run({"-f", sf, "login", "user"});
    check(x.rc == 0 && has(x.out, "user PIN accepted (10 tries left"),
          "the user PIN that was set from the pipe is the whole line, not the first piece");

    x = run_with_pipe(r, {kUser.substr(0, 6), kUser.substr(6), "\n"}, {"-f", "-", "login", "user"});
    check(x.rc == 0 && has(x.out, "user PIN accepted (10 tries left") && r.fake.counter[0] == 0,
          "a login with the PIN from a pipe in pieces uses the whole PIN and no try");

    x = run_with_pipe(r, {std::string(600, 'a'), std::string(600, 'b'), "\n"}, {"-f", "-", "login", "user"});
    check(x.rc == 1 && has(x.err, "is larger than 1024 bytes") && r.fake.counter[0] == 0,
          "input over the limit is refused and no try is used");

    x = run_with_pipe(r, {three() + kUser + "\n"}, {"-f", "-", "init"});
    check(x.rc == 1 && has(x.err, "has more than 3 line(s) and is refused") && has(x.err, "takes exactly 3") &&
                  !has(x.err, "are used"),
          "more lines than the command needs are refused, and the message says so");

    x = run_with_pipe(r, {kUser + "\n" + kAdmin + "\n" + kReset + "\n"}, {"-f", "-", "passwd"});
    check(x.rc == 1 && has(x.err, "has more than 2 line(s)") && r.fake.counter[0] == 0,
          "a three line file is refused for a command that takes two lines");
}

/* -s: one statistics line like alrng -s, only with -o, only for the random data commands */
static void test_statistics() {
    Rig r;
    const std::string f = g_dir + "/stats.bin";
    Result x = r.run({"-s", "-b", "20000", "-o", f, "entropy"});
    const size_t at = x.out.find("Recorded 20000 bytes to " + f + " file, download speed: ");
    check(x.rc == 0 && at != std::string::npos && read_file(f).size() == 20000, "-s prints the statistics line");
    check(has(x.out, " KB/s, retries: 0, sessions: 1\n") && !has(x.out, "wrote "),
          "the line has the retries and the sessions, and replaces the wrote line");
    x = r.run({"-s", "-n", "2", "-o", f, "noise"});
    check(has(x.out, "Recorded 32000 bytes to " + f + " file"), "noise has it too");
    x = r.run({"-s", "-b", "100", "-o", f, "noise1"});
    check(has(x.out, "Recorded 100 bytes to "), "noise1 has it too");
    x = r.run({"-s", "-b", "100", "-o", f, "noise2"});
    check(has(x.out, "Recorded 100 bytes to "), "noise2 has it too");
    x = r.run({"-b", "20000", "-o", f, "entropy"});
    check(!has(x.out, "Recorded") && !has(x.out, "KB/s") && has(x.out, "wrote " + f),
          "without -s there are no statistics");
    x = r.run({"-q", "-s", "-b", "20000", "-o", f, "entropy"});
    check(x.rc == 0 && x.out.empty() && read_file(f).size() == 20000, "-q keeps standard output empty, also with -s");

    /* a retry during the run is silent and is counted in the line */
    r.fake.tamper_next = FakeDevice::Truncate;
    x = r.run({"-s", "-b", "32000", "-o", f, "entropy"});
    check(x.rc == 0 && x.err.empty() && has(x.out, "Recorded 32000 bytes to ") &&
                  has(x.out, ", retries: 1, sessions: 2\n"),
          "a retry shows in the line and not on standard error");

    /* all tries used: an error on standard error, a non zero exit and no statistics */
    r.fake.tamper_next = FakeDevice::Truncate;
    r.fake.tamper_more = 2;
    x = r.run({"-s", "-b", "32000", "-o", f, "entropy"});
    check(x.rc == 1 && has(x.err, "after 3 tries") && !has(x.out, "Recorded"),
          "all tries used is an error, with no statistics line");

    /* the refusals */
    x = r.run({"-s", "stream"});
    check(x.rc == 2 && has(x.err, "stream has no statistics"), "stream refuses -s");
    x = r.run({"-s", "-b", "100", "entropy"});
    check(x.rc == 2 && has(x.err, "-s works only with"), "-s needs -o");
    x = r.run({"-s", "-o", f, "info"});
    check(x.rc == 2 && has(x.err, "-s works only with"), "-s is refused for other commands");
}

/* Ctrl-C during a download: the stop function, or an interrupted read, ends it with 130, closes the file and prints
 * no statistics. */
static void test_interrupt() {
    Rig r;
    const std::string f = g_dir + "/interrupt.bin";
    int blocks = 0;
    Result x = r.run({"-s", "-b", "100M", "-o", f, "entropy"}, [&] { return blocks++ >= 3; });
    check(x.rc == 130 && has(x.err, "interrupted after 48000 bytes") && !has(x.out, "Recorded") &&
                  read_file(f).size() == 48000,
          "entropy stops at the next block, keeps 3 blocks and exits with 130");
    blocks = 0;
    x = r.run({"-n", "100", "noise"}, [&] { return blocks++ >= 2; });
    check(x.rc == 130 && has(x.err, "interrupted after 32000 bytes"), "noise stops the same way, with no file");
    /* a read of the port that is cut by the interrupt check */
    r.fake.interrupt_reads = 1;
    x = r.run({"-b", "100M", "-o", f, "noise1"});
    check(x.rc == 130 && has(x.err, "interrupted after 0 bytes") && r.dev->retry_stats().retries == 0,
          "an interrupted read is not a retry");
    x = r.run({"-b", "32000", "-o", f, "noise1"});
    check(x.rc == 0 && read_file(f).size() == 32000 && r.dev->retry_stats().sessions == 2,
          "the next command opens a new session and works");
    /* another command */
    r.fake.interrupt_reads = 1;
    x = r.run({"health"});
    check(x.rc != 0 && has(x.err, "interrupted"),
          "any command ends with an error that says interrupted (main turns the exit code into 130)");
    /* stream: Ctrl-C is the normal end */
    r.fake.interrupt_reads = 0;
    const std::string out = g_dir + "/interrupt_stream.bin";
    FILE *tf = std::fopen(out.c_str(), "wb");
    Console con;
    con.divert_to(fileno(tf), false);
    std::fclose(tf);
    r.fake.interrupt_reads = 0;
    int n = 0;
    r.fake.interrupt_reads = 0;
    x = r.run({"stream"}, [&] { return n++ >= 2; }, &con);
    check(x.rc == 0 && read_file(out).size() == 2 * 16000, "stream ends with 0 at the stop function");
}

static void test_options() {
    auto parse = [](std::vector<std::string> a) {
        std::vector<const char *> v = {"tsigner"};
        for (auto &x : a) {
            v.push_back(x.c_str());
        }
        return parse_options(static_cast<int>(v.size()), v.data());
    };
    Parsed p = parse({"-qy", "-n5", "-p", "/dev/x", "-o", "out.bin", "dev.pub", "info"});
    check(p.exit_code == 0 && p.opt.quiet && p.opt.yes && p.opt.count == 5 && p.opt.have_count &&
                  p.opt.port == "/dev/x" && p.opt.out == "out.bin" && p.rest.size() == 2 && p.rest[0] == "dev.pub",
          "bundled flags, attached and separate arguments");
    p = parse({"-sq", "dev.pub", "entropy"});
    check(p.exit_code == 0 && p.opt.stats && p.opt.quiet, "-s is an option");
    p = parse({"-b", "10G", "dev.pub", "entropy"});
    check(p.opt.bytes == 10LL * 1024 * 1024 * 1024, "-b 10G");
    int64_t v = 0;
    check(parse_byte_count("64K", v) && v == 65536 && parse_byte_count("1000000", v) && v == 1000000 &&
                  parse_byte_count("2t", v) && v == 2LL << 40,
          "byte counts with suffixes");
    check(!parse_byte_count("0", v) && !parse_byte_count("-5", v) && !parse_byte_count("12X", v) &&
                  !parse_byte_count("", v) && !parse_byte_count("1KB", v) &&
                  !parse_byte_count("99999999999999999999", v) && !parse_byte_count("9000000T", v),
          "bad byte counts are refused");
    check(parse({"-b", "x", "k", "info"}).exit_code == 2, "-b with a bad number gives 2");
    check(parse({"-r", "2", "k", "sign", "1", "f"}).exit_code == 2, "-r is not an option, it gives 2");
    check(parse({"-z", "k", "info"}).exit_code == 2 && parse({"-p"}).exit_code == 2,
          "an unknown option and a missing argument give 2");
    check(parse({"-V"}).opt.version, "-V");
    p = parse({"k", "info", "-q"});
    check(!p.opt.quiet && p.rest.size() == 3, "options after the key file are not options");
    p = parse({"-f", "-", "k", "login", "user"});
    check(p.opt.pinfile == "-" && p.rest.size() == 3, "-f - is stdin");
    p = parse({"-q", "--", "-weird", "info"});
    check(p.rest.size() == 2 && p.rest[0] == "-weird", "-- ends the options");
}

static void test_info_clean_and_retries(Rig &r) {
    Result x = r.run({"info"});
    check(x.rc == 0 && has(x.out, "device state:     Uninitialized (no secrets set)") &&
                  has(x.out, "product:          TectroSigner PQ") && has(x.out, "firmware:         1.5") &&
                  has(x.out, "protocol version: 1") && has(x.out, "image write protection: on") &&
                  has(x.out, "flags:            0x00 (00000000)") && has(x.out, "serial matches the device key file") &&
                  !has(x.out, "WARNING"),
          "info of a clean device");
    const std::string s = r.pub.serial();
    check(has(x.out, "serial:           " + s + " (" + s.substr(0, 4) + "-" + s.substr(4, 4) + "-" + s.substr(8, 4) +
                             "-" + s.substr(12, 4) + ")"),
          "info prints the serial in groups");
    check(has(x.out, "command retries:  0") && has(x.out, "sessions opened:  1"),
          "info shows the retries and the sessions");
    r.fake.tamper_next = FakeDevice::Truncate;
    x = r.run({"info"});
    check(x.err.empty() && has(x.out, "command retries:  1") && has(x.out, "sessions opened:  2"),
          "info shows the retry and the new session after a cut off reply");
}

static void test_info_flags(Rig &r) {
    Result x;
    r.fake.flags = 0x01;
    x = r.run({"info"});
    check(has(x.out, "flags:            0x01 (00000001)") && !has(x.out, "WARNING") && !has(x.out, "development unit"),
          "flags 0x01 is shown as bits and gives no warning");
    r.fake.flags = 0x05;
    r.fake.protection = 0;
    x = r.run({"info"});
    check(has(x.out, "image write protection: off") && has(x.out, "flags:            0x05 (00000101)") &&
                  has(x.out, "WARNING: not a production unit") && !has(x.out, "development unit"),
          "flags are shown as bits with a generic warning, protection as off");
    r.fake.flags = 0x08;
    x = r.run({"info"});
    std::printf("--- info with flags 0x08 ---\n%s", x.out.c_str());
    check(has(x.out, "flags:            0x08 (00001000)") &&
                  has(x.out,
                      "WARNING: a storage write failed since power-up, the device worked around it. Replug it, and contact "
                      "support if this warning comes back.") &&
                  !has(x.out, "not a production unit"),
          "flags 0x08 gives the storage write warning only");
    r.fake.flags = 0x09;
    x = r.run({"info"});
    std::printf("--- info with flags 0x09 ---\n%s", x.out.c_str());
    check(has(x.out, "flags:            0x09 (00001001)") && has(x.out, "a storage write failed since power-up") &&
                  !has(x.out, "development unit") && !has(x.out, "not a production unit"),
          "flags 0x09 gives the storage warning only, bit 0 is silent");
    r.fake.flags = 0x05;
}

static void test_info_protection_and_state(Rig &r) {
    Result x;
    r.fake.protection = 0xFF;
    x = r.run({"info"});
    check(has(x.out, "image write protection: not available") && has(x.out, "the storage is not in a normal state"),
          "protection not available warns");
    r.fake.state = 3;
    r.fake.firmware_major = 2;
    x = r.run({"info"});
    check(x.rc == 1 && has(x.err, "info: this TectroSigner model (firmware 2.5) needs a newer version of tsigner"),
          "a newer model is refused");
    r.fake.firmware_major = 1;
    x = r.run({"info"});
    check(has(x.out, "TAMPERED") && has(x.out, "WARNING: the storage is not in a normal state"),
          "a Tampered device warns");
}

static void test_health_status(Rig &r) {
    Result x;
    x = r.run({"health"});
    check(x.rc == 0 && has(x.out, "health status: 0 (success)"), "health");
    r.fake.health_status = 5;
    x = r.run({"health"});
    check(x.rc == 1 && has(x.out, "health status: 5 (RCT failure, noise source 1)"), "a failed health test gives 1");
    x = r.run({"entropy"});
    check(x.rc == 1 && has(x.err, "block 0: device status 5 (RCT failure, noise source 1), no data"),
          "random data with a failed test");
}

static void test_info_and_health() {
    Rig r;
    test_info_clean_and_retries(r);
    test_info_flags(r);
    test_info_protection_and_state(r);
    test_health_status(r);
}

static void test_random() {
    Rig r;
    Result x = r.run({"entropy"});
    check(x.rc == 0 && has(x.out, "block 0: 16000 bytes, first 16: ") && !has(x.out, "block 1"),
          "one block by default");
    x = r.run({"-n", "3", "noise"});
    check(has(x.out, "block 2: 16000 bytes"), "-n 3");
    x = r.run({"-b", "20000", "entropy"});
    check(has(x.out, "block 0: 16000 bytes") && has(x.out, "block 1: 4000 bytes") && !has(x.out, "block 2"),
          "-b 20000 is a block and a cut block");

    const std::string f = g_dir + "/rand.bin";
    for (auto bytes : {1, 15999, 16000, 16001, 48000, 50001}) {
        x = r.run({"-b", std::to_string(bytes), "-o", f, "noise1"});
        check(x.rc == 0 && read_file(f).size() == static_cast<size_t>(bytes) && has(x.out, "wrote " + f),
              "-b " + std::to_string(bytes) + " writes exactly that many bytes");
    }
    x = r.run({"-b", "32000", "-o", f, "noise2"});
    check(read_file(f).size() == 32000, "two whole blocks");
    x = r.run({"-n", "2", "-o", f, "entropy"});
    check(read_file(f).size() == 32000, "-n 2 -o writes 32000 bytes");
    x = r.run({"-o", g_dir + "/no/such/dir/x.bin", "entropy"});
    check(x.rc == 1 && has(x.err, "cannot write"), "an output file that cannot be written gives 1");
}

static void test_secrets_and_init() {
    Rig r;
    const std::string sf = g_dir + "/secrets.txt";
    write_private(sf, three());
    Result x = r.run({"-f", sf, "login", "user"});
    check(x.rc == 1 && has(x.out, "login refused: status 34"), "login on an Uninitialized device is refused with 34");

    write_private(sf, kUser + "\n" + kAdmin + "\n");
    x = r.run({"-f", sf, "init"});
    check(x.rc == 1 && has(x.err, "has 2 line(s), 3 needed") && r.fake.state == 0, "init needs three lines");
    write_private(sf, kUser + "\n" + kUser + "\n" + kReset + "\n");
    x = r.run({"-f", sf, "init"});
    check(x.rc == 1 && has(x.err, "the user PIN and the admin PIN must differ") && r.fake.state == 0,
          "equal secrets are refused before sending");
    write_private(sf, "short\n" + kAdmin + "\n" + kReset + "\n");
    x = r.run({"-f", sf, "init"});
    check(x.rc == 1 && has(x.err, "line 1 of") && has(x.err, "must be 8 to 64 bytes") && !has(x.err, "short"),
          "a short line is refused and not printed");

    write_private(sf, three(), 0644);
    x = r.run({"-f", sf, "init"});
    check(x.rc == 1 && has(x.err, "must be private (chmod 600)") && r.fake.state == 0,
          "a secrets file that others can read is refused");
    write_private(sf, kUser + "\r\n" + kAdmin + "\r\n" + kReset + "\r\n");
    x = r.run({"-f", sf, "init"});
    check(x.rc == 0 && has(x.out, "init done:") && r.fake.state == 1 && r.fake.secret[0] == kUser,
          "init with CRLF lines");
    x = r.run({"-f", sf, "init"});
    check(x.rc == 1 && has(x.out, "init refused: status 34 (the device state does not allow this command)"),
          "a second init is refused");
    x = r.run({"-f", g_dir + "/nope", "init"});
    check(x.rc == 1 && has(x.err, "cannot open"), "a missing secrets file");

    write_private(sf, three());
    x = r.run({"-f", sf, "login", "user"});
    check(x.rc == 0 && has(x.out, "user PIN accepted (10 tries left,") &&
                  has(x.out, "The login lasts until this program ends"),
          "login user");
    x = r.run({"-f", sf, "login", "reset"});
    check(x.rc == 0 && has(x.out, "reset code accepted"), "a three line file gives the line of the role");
    write_private(sf, "wrong-user-pin\n");
    x = r.run({"-f", sf, "login", "user"});
    check(x.rc == 1 && has(x.out, "wrong user PIN: 9 tries left"), "a wrong secret shows the tries left");
    write_private(sf, kAdmin + "\n");
    x = r.run({"-f", sf, "login", "admin"});
    check(x.rc == 0, "a one line file gives its first line");
    r.fake.counter[0] = 8;
    write_private(sf, "wrong-user-pin\n");
    x = r.run({"-f", sf, "login", "user"});
    check(x.rc == 1 && has(x.out, "wrong user PIN: 1 try left (") && !has(x.out, "1 tries"),
          "one try left is said in the singular");
    r.fake.counter[0] = 10;
    write_private(sf, kUser + "\n");
    x = r.run({"-f", sf, "login", "user"});
    check(x.rc == 1 && has(x.out, "the user PIN is BLOCKED"), "a blocked secret");
    r.fake.counter[0] = 0;
    x = r.run({"logout"});
    check(x.rc == 0 && has(x.out, "logout: status 0 (success)"), "logout");
}

/* A device with the three secrets set, and the names of the files that the slot tests use. */
struct SlotRig {
    Rig r;
    std::string sf = g_dir + "/secrets.txt";
    std::string pub = g_dir + "/slot3.pub";
    std::string msg = g_dir + "/msg.bin", sig = g_dir + "/msg.sig";
    std::string data; /* the content of the message file */

    SlotRig() {
        write_private(sf, three());
        check(r.run({"-f", sf, "init"}).rc == 0, "init");
    }
};

/* keygen writes the public key, and refuses a used slot, a long label and a slot above 31. */
static void keygen_checks(SlotRig &s) {
    Rig &r = s.r;
    const std::string &sf = s.sf, &pub = s.pub, &msg = s.msg, &sig = s.sig;
    Result x;
    x = r.run({"-f", sf, "-o", pub, "keygen", "3", "release key"});
    check(x.rc == 0 && has(x.out, "slot 3: ML-DSA-87 key made, locked. Signing public key SHA-256 ") &&
                  has(x.out, "signing public key (2592 bytes) written to " + pub) && read_file(pub).size() == 2592,
          "keygen writes the public key");
    x = r.run({"-f", sf, "keygen", "3", "again"});
    check(x.rc == 1 && has(x.err, "keygen: status 39 (the slot is in use (a key is there already))"),
          "keygen into a used slot");
    x = r.run({"-f", sf, "keygen", "4", std::string(33, 'a')});
    check(x.rc == 1 && has(x.err, "a label is at most 32 bytes"), "a long label");
    x = r.run({"keygen", "40", "x"});
    check(x.rc == 2 && has(x.err, "the slot is a number from 0 to 31"), "a slot above 31");
}

/* list shows the slot, and pubkey gives the key. */
static void list_checks(SlotRig &s) {
    Rig &r = s.r;
    const std::string &sf = s.sf, &pub = s.pub, &msg = s.msg, &sig = s.sig;
    Result x;
    x = r.run({"-f", sf, "list"});
    check(x.rc == 0 && has(x.out, "slot  state    flags   algorithm  created (UTC)         label") &&
                  has(x.out, "   3  active   locked  ML-DSA-87 ") && has(x.out, " release key"),
          "list");
    x = r.run({"-f", sf, "-A", "list"});
    check(x.rc == 0 && has(x.out, "release key"), "list with -A uses the admin PIN");
    /* a label is data of the device. The device refuses control characters, but a damaged or other device could send
     * them, and they must not reach the terminal */
    r.fake.slots[3].label = "a\x1b[2Jb\nfake";
    x = r.run({"-f", sf, "-A", "list"});
    check(x.rc == 0 && x.out.find('\x1b') == std::string::npos && has(x.out, "a\\x1b[2Jb\\x0afake"),
          "list shows the control characters of a label escaped");
    r.fake.slots[3].label = "release key";
    const std::string pub2 = g_dir + "/slot3b.pub";
    x = r.run({"-f", sf, "-o", pub2, "pubkey", "3"});
    check(x.rc == 0 && read_file(pub2) == read_file(pub), "pubkey writes the same key");
    x = r.run({"-f", sf, "pubkey", "9"});
    check(x.rc == 1 && has(x.err, "pubkey: status 38 (the slot is empty)"), "pubkey of an empty slot");

    /* An output file is written to a temporary file and renamed over the target. */
    const std::string real = g_dir + "/real-target.pub";
    const std::string link = g_dir + "/link-target.pub";
    write_private(real, "old content", 0640);
    std::remove(link.c_str());
    if (symlink(real.c_str(), link.c_str()) != 0) {
        check(false, "symlink");
    }
    x = r.run({"-f", sf, "-o", link, "pubkey", "3"});
    struct stat lst;
    check(x.rc == 1 && has(x.err, "cannot write " + link + ": it is a symbolic link") &&
                  lstat(link.c_str(), &lst) == 0 && S_ISLNK(lst.st_mode) && read_file(real) == "old content",
          "an output file that is a link is refused, nothing is written, the link and the file behind it stay");
    write_private(g_dir + "/readonly.out", "read only data", 0444);
    if (geteuid() != 0) {
        x = r.run({"-f", sf, "-o", g_dir + "/readonly.out", "pubkey", "3"});
        check(x.rc == 1 && has(x.err, "cannot write " + g_dir + "/readonly.out: it exists and you may not write it") &&
                      read_file(g_dir + "/readonly.out") == "read only data",
              "an output file that is read-only is refused and stays as it was");
    }
    /* The output path is looked at before the PIN is asked and before the device is used: no HELLO, no login. */
    {
        const std::string ro = g_dir + "/readonly2.out";
        const std::string dirout = g_dir + "/folder-as-output";
        mkdir(dirout.c_str(), 0700);
        write_private(ro, "read only data", 0444);
        const std::string premsg = g_dir + "/pre-msg.bin";
        write_private(premsg, "a message", 0600);

        struct Case {
            std::string path, why, name;
        };

        std::vector<Case> cases = {{link, "it is a symbolic link", "a link"},
                                   {dirout, "it is a folder", "a folder"},
                                   {g_dir + "/no-such-folder/x.sig",
                                    "the folder " + g_dir + "/no-such-folder does not exist", "a missing folder"}};
        if (geteuid() != 0) {
            cases.push_back({ro, "it exists and you may not write it", "a read-only file"});
        }
        for (const std::string &command : {std::string("sign"), std::string("pubkey"), std::string("keygen")}) {
            for (const Case &k : cases) {
                const int hellos = r.fake.hellos, logins = r.fake.login_commands;
                std::vector<std::string> args = {"-f", sf, "-o", k.path, command};
                if (command == "sign") {
                    args.insert(args.end(), {"3", premsg});
                } else if (command == "pubkey") {
                    args.push_back("3");
                } else {
                    args.insert(args.end(), {"20", "x"});
                }
                x = r.run(args);
                check(x.rc == 1 && has(x.err, "cannot write " + k.path + ": " + k.why) && r.fake.hellos == hellos &&
                              r.fake.login_commands == logins,
                      command + " with " + k.name + " as the output is refused before the device is contacted");
            }
        }
        check(read_file(ro) == "read only data" && read_file(real) == "old content",
              "the refused files stay as they were");
        chmod(ro.c_str(), 0600);
    }
    chmod((g_dir + "/readonly.out").c_str(), 0600);
    write_private(real, "keep me", 0640);
    chmod(real.c_str(), 0640);
    x = r.run({"-f", sf, "-o", real, "pubkey", "3"});
    struct stat rst;
    check(x.rc == 0 && read_file(real) == read_file(pub) && stat(real.c_str(), &rst) == 0 &&
                  (rst.st_mode & 0777) == 0640,
          "an output file that exists keeps its mode when it is replaced");
    const std::string ro_dir = g_dir + "/readonly";
    mkdir(ro_dir.c_str(), 0700);
    write_private(ro_dir + "/old.pub", "old key", 0600);
    chmod(ro_dir.c_str(), 0500);
    if (geteuid() != 0) {
        x = r.run({"-f", sf, "-o", ro_dir + "/old.pub", "pubkey", "3"});
        check(x.rc == 1 && has(x.err, "cannot write " + ro_dir + "/old.pub") &&
                      read_file(ro_dir + "/old.pub") == "old key",
              "a write that fails reports the error and leaves the old file as it was");
    }
    chmod(ro_dir.c_str(), 0700);
    int leftovers = 0;
    for (const auto &entry : std::filesystem::directory_iterator(g_dir)) {
        leftovers += entry.path().filename().string().rfind(".tsigner-write-", 0) == 0;
    }
    check(leftovers == 0, "no temporary file is left behind");
}

/* label changes the label. */
static void label_checks(SlotRig &s) {
    Rig &r = s.r;
    const std::string &sf = s.sf, &pub = s.pub, &msg = s.msg, &sig = s.sig;
    Result x;
    x = r.run({"-f", sf, "label", "3", "renamed"});
    check(x.rc == 0 && has(x.out, "slot 3: label changed") && r.fake.slots[3].label == "renamed", "label");
    x = r.run({"-f", sf, "unlock", "3"});
    check(x.rc == 2, "unlock is not a command of tsigner, it gives 2");
}

/* sign writes a signature that is verified. */
static void sign_checks(SlotRig &s) {
    Rig &r = s.r;
    const std::string &sf = s.sf, &pub = s.pub, &msg = s.msg, &sig = s.sig;
    Result x;
    std::string &m = s.data;
    m.assign(70000, 0);
    for (size_t i = 0; i < m.size(); i++) {
        m[i] = static_cast<char>(i * 5 + 3);
    }
    write_private(msg, m, 0644);
    x = r.run({"-f", sf, "-o", sig, "sign", "3", msg});
    check(x.rc == 0 && has(x.out, "slot 3: signature made in ") &&
                  has(x.out, "verified with OpenSSL ML-DSA-87 against the signing public key of the slot") &&
                  has(x.out, "signature (4627 bytes) written to " + sig),
          "sign writes a verified signature");
}

/* verify accepts a good signature and refuses a wrong message and a file of the wrong size. */
static void verify_checks(SlotRig &s) {
    Rig &r = s.r;
    const std::string &sf = s.sf, &pub = s.pub, &msg = s.msg, &sig = s.sig;
    const std::string &m = s.data;
    Console con;
    FILE *mf = tmpfile();
    con.set_messages(mf);
    check(verify_command(con, pub, msg, sig) == 0 && has(slurp(mf), "VALID: ML-DSA-87 signature verified with OpenSSL"),
          "verify accepts it");
    std::string bad = m;
    bad[10] ^= 1;
    const std::string badmsg = g_dir + "/bad.bin";
    write_private(badmsg, bad, 0644);
    FILE *mf2 = tmpfile();
    con.set_messages(mf2);
    check(verify_command(con, pub, badmsg, sig) == 1 &&
                  has(slurp(mf2), "NOT VALID: the signature does not verify for this message and signing public key"),
          "verify refuses another message");
    FILE *mf3 = tmpfile();
    con.set_messages(mf3);
    check(verify_command(con, pub, msg, msg) == 1 && has(slurp(mf3), "NOT VALID: a signature is 4627 bytes"),
          "verify refuses a file of the wrong size");
    std::fclose(mf);
    std::fclose(mf2);
    std::fclose(mf3);
}

/* a bad signature is never written. */
static void sign_failure_checks(SlotRig &s) {
    Rig &r = s.r;
    const std::string &sf = s.sf, &pub = s.pub, &msg = s.msg, &sig = s.sig;
    Result x;
    r.fake.corrupt_signature = true;
    const std::string sig2 = g_dir + "/never.sig";
    unlink(sig2.c_str());
    x = r.run({"-f", sf, "-o", sig2, "sign", "3", msg});
    check(x.rc == 1 && has(x.err, "does NOT verify with OpenSSL. It is not written.") &&
                  access(sig2.c_str(), F_OK) != 0,
          "a bad signature is never written");
    r.fake.corrupt_signature = false;
    x = r.run({"-f", sf, "sign", "8", msg});
    check(x.rc == 1 && has(x.err, "sign: status 38 (the slot is empty)") && !has(x.err, "pubkey"),
          "sign in an empty slot names sign");
    x = r.run({"-f", sf, "sign", "3", "/dev/zero"});
    check(x.rc == 1 && has(x.err, "cannot read /dev/zero: it is not a regular file"),
          "sign refuses a device file (it would never end)");
    x = r.run({"-f", sf, "sign", "3", g_dir});
    check(x.rc == 1 && has(x.err, "it is not a regular file"), "sign refuses a folder");
    Console verify_console;
    check(verify_command(verify_console, pub, "/dev/zero", sig) == 1, "verify refuses a device file as the message");
    x = r.run({"-f", sf, "sign", "3", g_dir + "/missing"});
    check(x.rc == 1 && has(x.err, "cannot open"), "sign of a missing file");
}

/* delete unlocks and deletes in one command. */
static void delete_checks(SlotRig &s) {
    Rig &r = s.r;
    const std::string &sf = s.sf, &pub = s.pub, &msg = s.msg, &sig = s.sig;
    Result x;
    x = r.run({"-f", sf, "-y", "delete", "3"});
    check(x.rc == 0 && has(x.out, "slot 3 deleted") && r.fake.slots[3].state == 0, "delete -y unlocks and deletes");
}

static void test_slots_and_sign() {
    SlotRig s;
    keygen_checks(s);
    list_checks(s);
    label_checks(s);
    sign_checks(s);
    verify_checks(s);
    sign_failure_checks(s);
    delete_checks(s);
}

static void test_pins_and_reset() {
    Rig r;
    const std::string sf = g_dir + "/secrets.txt";
    write_private(sf, three());
    r.run({"-f", sf, "init"});

    write_private(sf, "wrong-user-pin\nbrand-new-pin-1\n");
    Result x = r.run({"-f", sf, "passwd"});
    check(x.rc == 1 && has(x.out, "wrong current user PIN: 9 tries left"), "passwd with a wrong PIN");
    write_private(sf, kUser + "\nbrand-new-pin-1\n");
    x = r.run({"-f", sf, "passwd"});
    check(x.rc == 0 && has(x.out, "the user PIN is changed (") && r.fake.secret[0] == "brand-new-pin-1", "passwd");
    write_private(sf, "brand-new-pin-1\nbrand-new-pin-1\n");
    x = r.run({"-f", sf, "passwd"});
    check(x.rc == 1 && has(x.err, "the new user PIN is the same as the old one, nothing is changed"),
          "passwd with the same PIN");
    for (int i = 0; i < 10; i++) {
        r.fake.counter[0]++;
    }
    write_private(sf, "brand-new-pin-1\nbrand-new-pin-1x\n");
    x = r.run({"-f", sf, "passwd"});
    check(x.rc == 1 && has(x.out, "the user PIN is BLOCKED. The admin PIN sets a new one: unblock user"),
          "passwd of a blocked PIN");

    write_private(sf, kAdmin + "\nanother-user-pin\n");
    x = r.run({"-f", sf, "unblock", "user"});
    check(x.rc == 0 && has(x.out, "a new user PIN is set") && r.fake.secret[0] == "another-user-pin" &&
                  r.fake.counter[0] == 0,
          "unblock user");
    for (int i = 0; i < 10; i++) {
        r.fake.counter[1]++;
    }
    write_private(sf, three());
    x = r.run({"-f", sf, "unblock", "admin"});
    check(x.rc == 0 && has(x.out, "the counter of the admin PIN is reset, the admin PIN is the same") &&
                  r.fake.counter[1] == 0,
          "unblock admin");
    write_private(sf, "wrong-reset-code\n");
    x = r.run({"-f", sf, "unblock", "admin"});
    check(x.rc == 1 && has(x.err, "wrong reset code, 9 tries left"), "unblock admin with a wrong code");
    x = r.run({"unblock", "root"});
    check(x.rc == 2, "unblock of something else is a usage error");

    write_private(sf, three());
    r.run({"-f", sf, "-y", "keygen", "2", "k"});
    r.fake.counter[2] = 0;
    r.fake.secret[0] = kUser;
    x = r.run({"-f", sf, "-y", "factory-reset"});
    check(x.rc == 0 && has(x.out, "factory-reset done:") && r.fake.state == 0 && r.fake.secret[0].empty(),
          "factory reset with -y");
    x = r.run({"-f", sf, "-y", "factory-reset"});
    check(x.rc == 0 && has(x.out, "the device is Uninitialized, there is nothing to erase"),
          "factory reset of an empty device");
    r.fake.state = 2;
    x = r.run({"-f", sf, "-y", "factory-reset"});
    check(x.rc == 1 && has(x.err, "the device is in state 2, which the factory reset does not accept"),
          "factory reset in another state");
    r.fake.state = 3;
    x = r.run({"-f", sf, "-y", "factory-reset"});
    check(has(x.out, "the device is Tampered: the reset needs no login"), "a Tampered device is reset without a login");
}

/* a stream with faults: a warning line with the time for each repeat, and the totals at the end */
static void test_stream_retries() {
    Rig r;
    const std::string out = g_dir + "/stream_retry.bin";
    {
        FILE *tf = std::fopen(out.c_str(), "wb");
        Console con;
        con.divert_to(fileno(tf), false);
        std::fclose(tf);
        int blocks = 0;
        r.fake.tamper_next = FakeDevice::Truncate; /* the first reply is cut off */
        Result x = r.run({"stream"}, [&] { return blocks++ >= 3; }, &con);
        check(x.rc == 0 && read_file(out).size() == 3 * 16000, "a stream goes on after a cut off reply");
        check(!has(x.err, "WARNING") && !has(x.err, "try 1 of") && !has(x.err, "retries") && x.err.empty(),
              "a retry prints nothing on standard error");
        check(r.dev->retry_stats().retries == 1 && r.dev->retry_stats().sessions == 2,
              "the library counted the retry and the new session");
    }
    {
        FILE *tf = std::fopen(out.c_str(), "wb");
        Console con;
        con.divert_to(fileno(tf), false);
        std::fclose(tf);
        int blocks = 0;
        r.fake.silent_replies = 1;
        Result x = r.run({"stream"}, [&] { return blocks++ >= 3; }, &con);
        check(x.rc == 0 && x.err.empty() && r.dev->retry_stats().retries == 2 && r.dev->retry_stats().sessions == 3,
              "no answer is repeated too, silently");
        blocks = 0;
        r.fake.tamper_next = FakeDevice::FlipBit;
        x = r.run({"stream"}, [&] { return blocks++ >= 3; }, &con);
        check(x.rc == 0 && x.err.empty() && r.dev->retry_stats().retries == 3 && r.dev->retry_stats().sessions == 4,
              "a damaged frame is repeated too, silently");
    }
    {
        /* all 3 tries fail: the stream ends with 1 and says so */
        Rig q;
        FILE *tf = std::fopen(out.c_str(), "wb");
        Console con;
        con.divert_to(fileno(tf), false);
        std::fclose(tf);
        q.fake.tamper_next = FakeDevice::Truncate;
        q.fake.tamper_more = 2;
        Result x = q.run({"stream"}, nullptr, &con);
        check(x.rc == 1 && has(x.err, "after 3 tries") && !has(x.err, "WARNING") &&
                      !has(x.err, "Opening a new session") && !has(x.err, "retries,"),
              "a stream that fails on all 3 tries ends with 1 and one error on standard error");
    }
    {
        /* a device status is not retried */
        Rig q;
        q.fake.health_status = 4;
        FILE *tf = std::fopen(out.c_str(), "wb");
        Console con;
        con.divert_to(fileno(tf), false);
        std::fclose(tf);
        Result x = q.run({"stream"}, nullptr, &con);
        check(x.rc == 1 && !has(x.err, "WARNING") && has(x.err, "device status 4"),
              "a failed health test is reported and not retried");
    }
}

/* With -f the secret is read from the file again after a retry, so sign and list work across a cut off answer */
static void test_relogin_with_file() {
    Rig r;
    const std::string sf = g_dir + "/relogin_secrets.txt";
    write_private(sf, three());
    check(r.run({"-f", sf, "init"}).rc == 0, "init");
    check(r.run({"-f", sf, "keygen", "3", "release key"}).rc == 0, "keygen");
    const std::string m = std::string(100, 'm');
    const std::string msg = g_dir + "/relogin_msg.bin";
    write_private(msg, m, 0644);
    const std::string sig = g_dir + "/relogin_sig.bin";

    /* the login, the key and then the answer of the signing is cut off (the first two answers are whole) */
    const int logins = r.fake.login_commands;
    r.fake.tamper_delay = 2;
    r.fake.tamper_next = FakeDevice::Truncate;
    Result x = r.run({"-f", sf, "-o", sig, "sign", "3", msg});
    check(x.rc == 0 && has(x.out, "slot 3: signature made in ") &&
                  has(x.out, "verified with OpenSSL ML-DSA-87 against the signing public key of the slot") &&
                  read_file(sig).size() == 4627,
          "sign works across a retry with -f");
    check(x.err.empty() && r.dev->retry_stats().retries >= 1, "the retry is silent");
    check(r.fake.login_commands == logins + 2, "the secret was read again and sent once more");
    check(!has(x.err, "wrong") && r.fake.counter[0] == 0, "no try was used");
    /* the same for a role command with the admin PIN (-A), read from line 2 of the file */
    r.fake.tamper_delay = 1;
    r.fake.tamper_next = FakeDevice::Truncate;
    x = r.run({"-f", sf, "-A", "list"});
    check(x.rc == 0 && has(x.out, "release key") && x.err.empty() && r.fake.counter[1] == 0,
          "list with the admin PIN works across a retry");
    /* the file is read again for each call: when it cannot be read any more, the repeat ends with status 36 and the
   * note */
    const std::string temp = g_dir + "/relogin_secrets_temp.txt";
    write_private(temp, three());
    r.dev->set_retry_observer([&](const RetryEvent &) {
        unlink(temp.c_str()); /* the file is removed between the failure and the new login */
    });
    r.fake.tamper_delay = 1;
    r.fake.tamper_next = FakeDevice::Truncate;
    const int logins2 = r.fake.login_commands;
    x = r.run({"-f", temp, "list"});
    check(x.rc == 1 && has(x.err, "status 36") && has(x.err, "A new session was opened after a communication error") &&
                  has(x.err, "Log in again") && r.fake.login_commands == logins2 + 1,
          "when the file is gone the command ends with status 36 and the note, and no secret is sent again");
    r.dev->set_retry_observer(nullptr);
}

static void test_stream() {
    Rig r;
    const std::string out = g_dir + "/stream.bin";
    {
        FILE *tf = std::fopen(out.c_str(), "wb");
        Console con;
        check(con.divert_to(fileno(tf), false), "divert to a file");
        std::fclose(tf);
        int blocks = 0;
        Result x = r.run({"stream"}, [&] { return blocks++ >= 4; }, &con);
        check(x.rc == 0 && read_file(out).size() == 4 * 16000, "stream writes whole blocks until it is told to stop");
        check(!has(x.out, "stream ended") && !has(x.out, "retries") && !has(x.err, "retries"),
              "stream prints no statistics at the end");
    }
    {
        /* the reader closes the pipe: that is the normal end and no error */
        int fds[2];
        if (pipe(fds) != 0) {
            check(false, "pipe");
            return;
        }
        std::signal(SIGPIPE, SIG_IGN);
        close(fds[0]);
        Console con;
        con.divert_to(fds[1], false);
        close(fds[1]);
        Result x = r.run({"stream"}, nullptr, &con);
        check(x.rc == 0 && !has(x.err, "cannot write"), "a closed pipe ends the stream without an error");
    }
    {
        r.fake.health_status = 4;
        int fds[2];
        if (pipe(fds) != 0) {
            check(false, "pipe");
            return;
        }
        Console con;
        con.divert_to(fds[1], false);
        Result x = r.run({"stream"}, nullptr, &con);
        check(x.rc == 1 && has(x.err, "stream: device status 4 (frequency test failure), no more data"),
              "a failed health test ends the stream with 1");
        close(fds[0]);
        close(fds[1]);
    }
}

int main() {
    g_dir = make_temp_dir("ts_cli_");
    test_options();
    test_info_and_health();
    test_random();
    test_statistics();
    test_interrupt();
    test_secrets_and_init();
    test_secrets_from_a_pipe();
    test_core_dumps_are_off();
    test_slots_and_sign();
    test_pins_and_reset();
    test_stream();
    test_stream_retries();
    test_relogin_with_file();
    const std::string cmd = "rm -rf '" + g_dir + "'";
    if (std::system(cmd.c_str()) != 0) {
        std::fprintf(stderr, "could not remove %s\n", g_dir.c_str());
    }
    return summary("cli");
}
