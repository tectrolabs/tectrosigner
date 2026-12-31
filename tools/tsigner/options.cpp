/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "options.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "tectrosigner/version.h"

namespace tsigner {

bool parse_byte_count(const std::string &text, int64_t &out) {
    if (text.empty()) {
        return false;
    }
    char *end = nullptr;
    errno = 0;
    unsigned long long v = std::strtoull(text.c_str(), &end, 10);
    if (end == text.c_str() || errno != 0 || text[0] == '-') {
        return false;
    }
    unsigned long long mult = 1;
    if (*end != 0) {
        if (end[1] != 0) {
            return false;
        }
        switch (*end) {
            case 'k':
            case 'K':
                mult = 1ULL << 10;
                break;
            case 'm':
            case 'M':
                mult = 1ULL << 20;
                break;
            case 'g':
            case 'G':
                mult = 1ULL << 30;
                break;
            case 't':
            case 'T':
                mult = 1ULL << 40;
                break;
            default:
                return false;
        }
    }
    if (v == 0 || v > (static_cast<unsigned long long>(INT64_MAX) / mult)) {
        return false;
    }
    out = static_cast<int64_t>(v * mult);
    return true;
}

Parsed parse_options(int argc, const char *const *argv) {
    Parsed p;
    int i = 1;
    for (; i < argc; i++) {
        const char *a = argv[i];
        if (std::strcmp(a, "--") == 0) {
            i++;
            break;
        }
        if (a[0] != '-' || a[1] == 0) {
            break; /* the first word that is not an option */
        }
        for (const char *c = a + 1; *c; c++) {
            switch (*c) {
                case 'l':
                    p.opt.list = true;
                    break;
                case 'y':
                    p.opt.yes = true;
                    break;
                case 'q':
                    p.opt.quiet = true;
                    break;
                case 's':
                    p.opt.stats = true;
                    break;
                case 'V':
                    p.opt.version = true;
                    return p;
                case 'A':
                    p.opt.use_admin = true;
                    break;
                case 'p':
                case 'o':
                case 'n':
                case 'f':
                case 'b': {
                    const char *arg = nullptr;
                    if (c[1]) {
                        arg = c + 1;
                    } else if (i + 1 < argc) {
                        arg = argv[++i];
                    } else {
                        p.show_usage = true;
                        p.exit_code = 2;
                        return p;
                    }
                    if (*c == 'p') {
                        p.opt.port = arg;
                    } else if (*c == 'o') {
                        p.opt.out = arg;
                        p.opt.have_out = true;
                    } else if (*c == 'f') {
                        p.opt.pinfile = arg;
                        p.opt.have_pinfile = true;
                    } else if (*c == 'n') {
                        p.opt.count = std::atoi(arg);
                        p.opt.have_count = true;
                    } else {
                        if (!parse_byte_count(arg, p.opt.bytes)) {
                            std::fprintf(
                                    stderr,
                                    "-b is a number of bytes, at least 1, with an optional K, M, G or T (powers of 1024)\n");
                            p.exit_code = 2;
                            return p;
                        }
                    }
                    c += std::strlen(c) - 1; /* the rest of this word was the argument */
                    break;
                }
                default:
                    p.show_usage = true;
                    p.exit_code = 2;
                    return p;
            }
        }
    }
    for (; i < argc; i++) {
        p.rest.push_back(argv[i]);
    }
    return p;
}

std::string version_text() {
    std::string t;
#if defined(__APPLE__)
    t += "tsigner for macOS (the port is found through IOKit)\n";
#elif defined(__linux__)
    t += "tsigner for Linux (the port is found through sysfs, /dev/ttyACM*)\n";
#elif defined(__FreeBSD__)
    t += "tsigner for FreeBSD (the port is found through the umodem devices, -p /dev/cuaU0 overrides)\n";
#elif defined(_WIN32)
    t += "tsigner for Windows (the port is found through SetupAPI, -p COMn overrides)\n";
#else
    t += "tsigner for another system (give the port with -p)\n";
#endif
    t += "OpenSSL: " + tectrosigner::openssl_runtime_version() + "\n";
    t += "sign and verify (ML-DSA-87 check with OpenSSL): yes\n";
    t += std::string("library: tectrosigner ") + tectrosigner::version() + "\n";
    return t;
}

}  // namespace tsigner
