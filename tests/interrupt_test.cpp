/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* Ctrl-C and SIGTERM stop the real tsigner program within about a second, whatever it waits for, and the port is free
 * again after that. The device end is a pseudo terminal that never answers, so the program is blocked in a read of the
 * port. Argument 1 is the path of tsigner. */
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <atomic>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "keys.h"
#include "support.h"
#include "tectrosigner/serial_port.h"

using namespace tectrosigner;
using namespace tstest;

static long long ms_since(std::chrono::steady_clock::time_point t) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t).count();
}

/* Starts tsigner with its standard output and error thrown away, sends the signal after wait_ms and reports the exit
 * code (128 plus the signal when a signal ended it) and how long the program took after the signal. */
static std::string g_errfile;

static int run_and_signal(const std::string &program, const std::vector<std::string> &args, int sig, int wait_ms,
                          long long &after_ms) {
    const pid_t pid = fork();
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        dup2(dn, 1);
        int ef = open(g_errfile.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        dup2(ef >= 0 ? ef : dn, 2);
        std::vector<char *> argv;
        argv.push_back(const_cast<char *>(program.c_str()));
        for (const std::string &a : args) {
            argv.push_back(const_cast<char *>(a.c_str()));
        }
        argv.push_back(nullptr);
        execv(program.c_str(), argv.data());
        _exit(127);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(wait_ms));
    const auto t0 = std::chrono::steady_clock::now();
    kill(pid, sig);
    int status = 0;
    const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(12);
    while (waitpid(pid, &status, WNOHANG) == 0) {
        if (std::chrono::steady_clock::now() > limit) {
            kill(pid, SIGKILL); /* the program of this test, never another */
            waitpid(pid, &status, 0);
            after_ms = ms_since(t0);
            return -1;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    after_ms = ms_since(t0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

/* Each case is run twice: blocked in a write and blocked in a read, and each time the port must be free again. */
static void run_signal_cases(const std::string &program, const std::string &keyfile, const std::string &slave,
                             int master) {
    struct Case {
        const char *name;
        std::vector<std::string> args;
        int sig;
    };

    const std::vector<Case> cases = {
            {"entropy download, SIGINT", {"-p", slave, "-b", "300M", "-o", "/dev/null", keyfile, "entropy"}, SIGINT},
            {"noise download, SIGINT", {"-p", slave, "-n", "5000", keyfile, "noise"}, SIGINT},
            {"stream, SIGINT", {"-p", slave, keyfile, "stream"}, SIGINT},
            {"entropy download, SIGTERM", {"-p", slave, "-b", "300M", "-o", "/dev/null", keyfile, "entropy"}, SIGTERM},
            {"info, SIGINT", {"-p", slave, keyfile, "info"}, SIGINT},
    };
    /* Two situations. Nobody reads the device end, so the program is blocked in a write (the pseudo terminal holds about
   * a kilobyte). Or a thread reads and throws away what the program sends, so the program is blocked in a read. */
    for (const bool drain : {false, true}) {
        std::atomic<bool> drain_stop(false);
        std::thread drainer;
        if (drain) {
            drainer = std::thread([&] {
                uint8_t junk[4096];
                while (!drain_stop) {
                    struct pollfd p = {master, POLLIN, 0};
                    if (poll(&p, 1, 50) > 0 && (p.revents & POLLIN)) {
                        if (::read(master, junk, sizeof junk) <= 0) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(5));
                        }
                    }
                }
            });
        }
        for (const Case &c : cases) {
            const std::string label = std::string(c.name) + (drain ? " (blocked in a read)" : " (blocked in a write)");
            long long after = 0;
            /* 700 ms in: the program has opened the port and waits for the answer to HELLO, which never comes */
            const int rc = run_and_signal(program, c.args, c.sig, 700, after);
            check(rc == 130, label + ": exit code 130 (got " + std::to_string(rc) + ")");
            if (rc != 130) {
                const std::string show = "sed 's/^/    tsigner said: /' '" + g_errfile + "' >&2";
                if (std::system(show.c_str()) != 0) {
                    std::fprintf(stderr, "no output\n");
                }
            }
            check(after < 1000, label + ": ends within a second of the signal (took " + std::to_string(after) + " ms)");
            /* the port was closed cleanly, so it can be opened at once */
            bool free_again = false;
            try {
                std::unique_ptr<SerialPort> sp = SerialPort::open(slave);
                free_again = sp != nullptr;
            } catch (const IoError &e) {
                std::fprintf(stderr, "%s\n", e.what());
            }
            check(free_again, label + ": the port can be opened again");
        }
        drain_stop = true;
        if (drainer.joinable()) {
            drainer.join();
        }
    }
}

/* The key file of the device. */
static void write_key_file(const std::string &keyfile) {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-1024"),
                                                            EVP_PKEY_free);
    FILE *kf = std::fopen(keyfile.c_str(), "w");
    check(kf && PEM_write_PUBKEY(kf, key.get()) == 1, "a key file");
    if (kf) {
        std::fclose(kf);
    }
    make_private(keyfile); /* the product refuses a device key file that others can write, whatever the umask */
}

int main(int argc, char **argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: interrupt_test <tsigner>\n");
        return 2;
    }
    const std::string program = argv[1];
    const std::string dir = make_temp_dir("ts_int_");
    const std::string keyfile = dir + "/device.pub";
    g_errfile = dir + "/stderr.txt";
    write_key_file(keyfile);

    int master = posix_openpt(O_RDWR | O_NOCTTY);
    check(master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0, "a pseudo terminal");
    const std::string slave = ptsname(master);

    run_signal_cases(program, keyfile, slave, master);

    close(master);
    const std::string rm = "rm -rf '" + dir + "'";
    if (std::system(rm.c_str()) != 0) {
        std::fprintf(stderr, "could not remove %s\n", dir.c_str());
    }
    return summary("interrupt");
}
