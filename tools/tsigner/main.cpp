/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* The tsigner program: the options, the lookup and opening of the device, and the dispatch of a command. */

#include <csignal>
#include <cstdio>
#include <cstring>
#include <string>

#ifdef _WIN32
#include <windows.h>

/* True only for a real console. _isatty is true for every character device, so it would refuse NUL, which is a way to
 * throw the output of stream away. GetConsoleMode fails for NUL, a pipe and a file. */
static bool stdout_is_terminal() {
    const HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    return h != nullptr && h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode) != 0;
}
#else
#include <unistd.h>

static bool stdout_is_terminal() {
    return isatty(fileno(stdout)) != 0;
}
#endif

#include "commands.h"
#include "core/key_file_warnings.h"
#include "console.h"
#include "options.h"
#include "terminal.h"
#include "tectrosigner/discovery.h"
#include "tectrosigner/serial_port.h"
#include "tectrosigner/status.h"

using namespace tsigner;
using namespace tectrosigner;

namespace {

volatile std::sig_atomic_t g_interrupted = 0;

/* The first signal asks the program to stop. The default action comes back, so a second one ends it at once even if a
 * wait does not look at the flag. */
void on_signal(int sig) {
    g_interrupted = 1;
    std::signal(sig, SIG_DFL);
}

/* Catches SIGINT and SIGTERM. On POSIX systems without SA_RESTART, so a read or write that is blocked in the port
 * returns with EINTR and the port code looks at the flag. */
void catch_signals() {
#ifdef _WIN32
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
#else
    struct sigaction sa;
    std::memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
#endif
}

std::string group_serial(const std::string &s) {
    return s.substr(0, 4) + "-" + s.substr(4, 4) + "-" + s.substr(8, 4) + "-" + s.substr(12, 4);
}

/* Version, usage and a failed parse end the program before anything else. Returns true when the program ends. */
bool ends_early(const Parsed &p, int &rc) {
    if (p.opt.version) {
        std::fputs(version_text().c_str(), stdout);
        rc = 0;
    } else if (p.show_usage) {
        print_usage();
        rc = 2;
    } else if (p.exit_code != 0) {
        rc = p.exit_code;
    } else {
        return false;
    }
    return true;
}

/* The checks and the set-up of standard output that come before the command line is looked at. Returns 0 to go on. */
int prepare_console(const Parsed &p, Console &con) {
    const Options &opt = p.opt;
    if (opt.quiet && opt.list) {
        std::fprintf(stderr, "-q has no use with -l, which only prints\n");
        return 2;
    }
    const bool to_stdout = opt.have_out && opt.out == "/dev/stdout";
    const std::string cmd = p.rest.size() >= 2 ? p.rest[1] : "";
    if (opt.quiet || to_stdout || cmd == "stream") {
        if (cmd == "stream" && stdout_is_terminal()) {
            std::fprintf(stderr, "stream writes binary data, redirect it to a file or pipe it into a program\n");
            return 2;
        }
        if (!con.divert(opt.quiet)) {
            return 1;
        }
    }
    return 0;
}

/* The port: the one of -p, or the one found by the serial of the key file. Returns 0, or prints why and returns 1. */
int choose_port(const Options &opt, const PublicKeyFile &key, Console &con, std::string &port) {
    port = opt.port;
    if (!port.empty()) {
        return 0;
    }
    if (!lookup_supported()) {
        std::fprintf(stderr, "this system cannot look the device up, give its port with -p\n");
        return 1;
    }
    const FindResult f = find_port(key.serial());
    if (f.kind != FindResult::Found) {
        std::fprintf(stderr, "%s\n", f.message.c_str());
        return 1;
    }
    port = f.port;
    con.say("device with serial %s at %s\n", key.serial().c_str(), port.c_str());
    return 0;
}

/* From here Ctrl-C and SIGTERM stop the program within about 100 ms, because the port looks at the flag between slices. */
void install_interrupts(SerialPort &port) {
    catch_signals();
#ifdef SIGPIPE
    std::signal(SIGPIPE, SIG_IGN);
#endif
    port.set_interrupt_check([] { return g_interrupted != 0; });
}

/* Opens the session. When the device refuses or does not answer it prints why, sets rc to 1 and returns null. */
std::unique_ptr<Device> open_session(SerialPort &port, const PublicKeyFile &key, const Options &opt, int &rc) {
    try {
        std::unique_ptr<Device> dev = Device::open(port, key, SessionOptions(), RetryPolicy());
        prepare_device(*dev, opt);
        return dev;
    } catch (const Error &e) {
        if (e.kind() == ErrorKind::DeviceStatus) {
            std::fprintf(stderr, "the device refused the session: status %d (%s)\n", e.status(),
                         status_text(e.status()));
        } else {
            std::fprintf(stderr, "%s\n", e.what());
        }
        rc = 1;
        return nullptr;
    }
}

/* Reads the key file, finds and opens the device and runs the command. */
int run_on_device(const Options &opt, Console &con, const std::string &key_path, const std::string &cmd,
                  const std::vector<std::string> &args) {
    try {
        /* the file is checked and read through one handle, a link or a file that others can write is refused */
        const KeyFileRead read = read_key_file(key_path);
        if (!read.problem.empty()) {
            std::fprintf(stderr, "%s\n", read.problem.c_str());
            return 1;
        }
        const std::string parent_problem = check_parent_folder(key_path);
        if (!parent_problem.empty()) {
            std::fprintf(stderr, "%s\n", parent_problem.c_str());
            return 1;
        }
        const PublicKeyFile key = PublicKeyFile::from_pem(read.pem, key_path);
        if (!opt.quiet) {
            for (const std::string &w : read.warnings) {
                std::fprintf(stderr, "%s\n", w.c_str());
            }
        }
        con.say("device key file serial: %s\n", group_serial(key.serial()).c_str());
        std::string port;
        if (int bad = choose_port(opt, key, con, port)) {
            return bad;
        }
        std::unique_ptr<SerialPort> sp = SerialPort::open(port);
        install_interrupts(*sp);
        int rc = 0;
        std::unique_ptr<Device> dev = open_session(*sp, key, opt, rc);
        if (!dev) {
            return rc;
        }
        Context ctx{con, opt, key, *dev};
        ctx.stop_requested = [] { return g_interrupted != 0; };
        rc = run_command(ctx, cmd, args);
        return (g_interrupted != 0 && rc != 0) ? 130 : rc;
    } catch (const InterruptedError &) {
        std::fprintf(stderr, "interrupted\n");
        return 130;
    } catch (const std::exception &e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}

}  // namespace

int main(int argc, char **argv) {
    disable_core_dumps();
    const Parsed p = parse_options(argc, argv);
    int rc = 0;
    if (ends_early(p, rc)) {
        return rc;
    }
    Console con;
    if (int bad = prepare_console(p, con)) {
        return bad;
    }
    if (p.opt.list) {
        list_devices_command(con);
        return 0;
    }
    if (p.rest.size() == 4 && p.rest[0] == "verify") {
        return verify_command(con, p.rest[1], p.rest[2], p.rest[3]);
    }
    if (p.rest.size() < 2) {
        print_usage();
        return 2;
    }
    const std::vector<std::string> args(p.rest.begin() + 2, p.rest.end());
    if (int bad = check_command_line(p.opt, p.rest[1], args)) {
        return bad;
    }
    return run_on_device(p.opt, con, p.rest[0], p.rest[1], args);
}
