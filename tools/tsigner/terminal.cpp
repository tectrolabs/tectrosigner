/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "terminal.h"

#include <cerrno>
#include <cstdio>
#include <cstring>

#include <fcntl.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <sys/resource.h>
#include <termios.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif

#include "crypto/crypto.h"
#include "tectrosigner/device.h"

namespace tsigner {

using tectrosigner::kSecretMaxBytes;
using tectrosigner::kSecretMinBytes;
using tectrosigner::Secret;

#ifdef _WIN32

namespace {

/* the console, whatever is redirected */
struct Console2 {
    HANDLE in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            OPEN_EXISTING, 0, nullptr);
    HANDLE out = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                             OPEN_EXISTING, 0, nullptr);

    ~Console2() {
        if (in != INVALID_HANDLE_VALUE) {
            CloseHandle(in);
        }
        if (out != INVALID_HANDLE_VALUE) {
            CloseHandle(out);
        }
    }

    bool ok() const { return in != INVALID_HANDLE_VALUE && out != INVALID_HANDLE_VALUE; }

    void write(const char *s) const {
        DWORD n = 0;
        WriteFile(out, s, static_cast<DWORD>(std::strlen(s)), &n, nullptr);
    }

    /* one line, at most cap bytes kept, returns its full length */
    size_t line(char *buf, size_t cap) const {
        size_t n = 0;
        char c;
        DWORD got = 0;
        while (ReadFile(in, &c, 1, &got, nullptr) && got == 1 && c != '\n') {
            if (c == '\r') {
                continue;
            }
            if (n < cap) {
                buf[n] = c;
            }
            n++;
        }
        return n;
    }
};

}  // namespace

bool prompt_secret(const char *prompt, Secret &out) {
    Console2 t;
    if (!t.ok()) {
        std::fprintf(stderr, "no terminal to read the secret from, use -f file\n");
        return false;
    }
    t.write(prompt);
    DWORD mode = 0;
    GetConsoleMode(t.in, &mode);
    SetConsoleMode(t.in, mode & ~static_cast<DWORD>(ENABLE_ECHO_INPUT));
    char buf[kSecretMaxBytes + 1];
    size_t n = t.line(buf, kSecretMaxBytes);
    SetConsoleMode(t.in, mode);
    t.write("\n");
    bool ok = n >= kSecretMinBytes && n <= kSecretMaxBytes;
    if (ok) {
        out = Secret(tectrosigner::ByteView(reinterpret_cast<const uint8_t *>(buf), n));
    } else {
        std::fprintf(stderr, "a secret is %d to %d bytes, this one was %s\n", static_cast<int>(kSecretMinBytes),
                     static_cast<int>(kSecretMaxBytes), n < kSecretMinBytes ? "too short" : "too long");
    }
    tectrosigner::crypto::cleanse(buf, sizeof buf);
    return ok;
}

bool confirm_on_terminal(const std::string &question, const std::string &want, const char *no_terminal_message) {
    Console2 t;
    if (!t.ok()) {
        std::fprintf(stderr, "%s\n", no_terminal_message);
        return false;
    }
    t.write(question.c_str());
    char buf[32];
    size_t n = t.line(buf, sizeof buf - 1);
    if (n >= sizeof buf) {
        n = sizeof buf - 1;
    }
    buf[n] = 0;
    return want == buf;
}

#else /* POSIX */

bool prompt_secret(const char *prompt, Secret &out) {
    int fd = open("/dev/tty", O_RDWR);
    if (fd < 0) {
        std::fprintf(stderr, "no terminal to read the secret from, use -f file\n");
        return false;
    }
    if (write(fd, prompt, std::strlen(prompt)) < 0) {
        close(fd);
        return false;
    }
    struct termios old, t;
    tcgetattr(fd, &old);
    t = old;
    t.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    tcsetattr(fd, TCSAFLUSH, &t);
    char buf[kSecretMaxBytes + 1];
    size_t n = 0;
    char c;
    while (read(fd, &c, 1) == 1 && c != '\n' && c != '\r') {
        if (n < kSecretMaxBytes) {
            buf[n] = c;
        }
        n++;
    }
    tcsetattr(fd, TCSAFLUSH, &old);
    if (write(fd, "\n", 1) < 0) { /* the line is read anyway */
    }
    close(fd);
    bool ok = n >= kSecretMinBytes && n <= kSecretMaxBytes;
    if (ok) {
        out = Secret(tectrosigner::ByteView(reinterpret_cast<const uint8_t *>(buf), n));
    } else {
        std::fprintf(stderr, "a secret is %d to %d bytes, this one was %s\n", static_cast<int>(kSecretMinBytes),
                     static_cast<int>(kSecretMaxBytes), n < kSecretMinBytes ? "too short" : "too long");
    }
    tectrosigner::crypto::cleanse(buf, sizeof buf);
    tectrosigner::crypto::cleanse(&c, 1);
    return ok;
}

bool confirm_on_terminal(const std::string &question, const std::string &want, const char *no_terminal_message) {
    int fd = open("/dev/tty", O_RDWR);
    if (fd < 0) {
        std::fprintf(stderr, "%s\n", no_terminal_message);
        return false;
    }
    if (write(fd, question.c_str(), question.size()) < 0) {
        close(fd);
        return false;
    }
    char got[32];
    size_t n = 0;
    char c;
    while (read(fd, &c, 1) == 1 && c != '\n' && c != '\r') {
        if (n < sizeof got - 1) {
            got[n++] = c;
        }
    }
    got[n] = 0;
    close(fd);
    return want == got;
}

#endif

void disable_core_dumps() {
#ifndef _WIN32
    struct rlimit none;
    none.rlim_cur = 0;
    none.rlim_max = 0;
    setrlimit(RLIMIT_CORE, &none);
#ifdef __linux__
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
#endif
}

bool file_secrets(const std::string &path, int min_lines, int max_lines, std::vector<Secret> &out) {
    /* Room for 3 secrets of 64 bytes with their line ends, with a good margin. The buffer has one byte more than the
     * limit, so that a file over the limit is seen and refused. */
    constexpr size_t kMaxFileBytes = 1024;
    uint8_t buf[kMaxFileBytes + 1];
    const bool from_stdin = path == "-";
    size_t got = 0;
    bool read_failed = false;
#ifdef _WIN32
    FILE *f = from_stdin ? stdin : std::fopen(path.c_str(), "rb");
    if (!f) {
        std::fprintf(stderr, "cannot open %s: %s\n", path.c_str(), std::strerror(errno));
        return false;
    }
    /* a pipe gives its data in pieces, so read until the end of the file */
    while (got < sizeof buf) {
        const size_t n = std::fread(buf + got, 1, sizeof buf - got, f);
        if (n == 0) {
            read_failed = std::ferror(f) != 0;
            break;
        }
        got += n;
    }
    if (!from_stdin) {
        std::fclose(f);
    }
#else
    int fd = from_stdin ? 0 : open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        std::fprintf(stderr, "cannot open %s: %s\n", path.c_str(), std::strerror(errno));
        return false;
    }
    struct stat sb;
    if (fd != 0 && (fstat(fd, &sb) != 0 || (sb.st_mode & 077) != 0)) {
        std::fprintf(stderr, "%s must be private (chmod 600), it holds secrets\n", path.c_str());
        close(fd);
        return false;
    }
    /* A pipe gives its data in pieces and one read may return only the first piece. A PIN that is cut short must never be
     * used, so read until the end of the file. */
    while (got < sizeof buf) {
        const ssize_t r = read(fd, buf + got, sizeof buf - got);
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r < 0) {
            read_failed = true;
            break;
        }
        if (r == 0) {
            break;
        }
        got += static_cast<size_t>(r);
    }
    if (fd != 0) {
        close(fd);
    }
#endif
    if (read_failed) {
        std::fprintf(stderr, "cannot read %s\n", path.c_str());
        tectrosigner::crypto::cleanse(buf, sizeof buf);
        return false;
    }
    if (got > kMaxFileBytes) {
        std::fprintf(stderr, "%s is larger than %d bytes, it is not a file of secrets\n", path.c_str(),
                     static_cast<int>(kMaxFileBytes));
        tectrosigner::crypto::cleanse(buf, sizeof buf);
        return false;
    }
    if (got == 0) {
        std::fprintf(stderr, "%s is empty\n", path.c_str());
        return false;
    }
    std::vector<Secret> v;
    size_t start = 0;
    for (size_t i = 0; i <= got; i++) {
        if (i == got || buf[i] == '\n') {
            size_t len = i - start;
            if (i == got && len == 0) {
                break; /* the line end of the last line is not another line */
            }
            if (static_cast<int>(v.size()) >= max_lines) {
                std::fprintf(
                        stderr,
                        "%s has more than %d line(s) and is refused. The command takes %s%d, and a file with extra "
                        "lines is not used, so that no secret is dropped or sent in the wrong place by mistake\n",
                        path.c_str(), max_lines, min_lines == max_lines ? "exactly " : "at most ", max_lines);
                tectrosigner::crypto::cleanse(buf, sizeof buf);
                return false;
            }
            if (len > 0 && buf[start + len - 1] == '\r') {
                len--;
            }
            if (len < kSecretMinBytes || len > kSecretMaxBytes) {
                std::fprintf(stderr, "line %d of %s must be %d to %d bytes\n", static_cast<int>(v.size()) + 1,
                             path.c_str(), static_cast<int>(kSecretMinBytes), static_cast<int>(kSecretMaxBytes));
                tectrosigner::crypto::cleanse(buf, sizeof buf);
                return false;
            }
            v.push_back(Secret(tectrosigner::ByteView(buf + start, len)));
            start = i + 1;
        }
    }
    bool ok = false;
    if (static_cast<int>(v.size()) >= min_lines) {
        ok = true;
        out = std::move(v);
    } else {
        std::fprintf(stderr, "%s has %d line(s), %d needed\n", path.c_str(), static_cast<int>(v.size()), min_lines);
    }
    tectrosigner::crypto::cleanse(buf, sizeof buf);
    return ok;
}

}  // namespace tsigner
