/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "log.h"

#include <chrono>
#include <cstdio>
#include <ctime>
#include <mutex>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "core/text_escape.h"

namespace tectrosigner {
namespace pkcs11 {
namespace {
std::mutex g_mutex;
std::string g_path;
std::string g_refused; /* the path of a log file that was refused, named once on stderr */
}  // namespace

void log_set_path(const std::string &path) {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_path = path;
}

void log_line(const std::string &text) {
    try {
        std::lock_guard<std::mutex> lock(g_mutex);
        if (g_path.empty()) {
            return;
        }
#ifdef _WIN32
        FILE *f = std::fopen(g_path.c_str(), "a");
#else
        /* Append only, private, and never through a link that somebody put in the place of the log. O_NONBLOCK keeps the
         * open of a FIFO from waiting for a reader, the type is checked on the open file below. */
        const int fd = ::open(g_path.c_str(),
                              O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY, 0600);
        FILE *f = nullptr;
        if (fd >= 0) {
            struct stat st;
            const char *why = nullptr;
            if (fstat(fd, &st) != 0) {
                why = "it cannot be examined";
            } else if (!S_ISREG(st.st_mode)) {
                why = "it is not a regular file";
            } else if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
                why = "group or others can write it (chmod 600)";
            }
            if (why) {
                if (g_refused !=
                    g_path) { /* said once for each path, so the log of a busy module does not flood stderr */
                    g_refused = g_path;
                    std::fprintf(stderr, "tectrosigner-pkcs11: the log file %s is not used: %s\n",
                                 escape_control(g_path).c_str(), why);
                }
                ::close(fd);
                return;
            }
            const int flags = fcntl(fd, F_GETFL);
            if (flags >= 0) {
                fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
            }
            f = ::fdopen(fd, "a");
            if (!f) {
                ::close(fd);
            }
        }
#endif
        if (!f) {
            return;
        }
        const std::time_t now = std::time(nullptr);
        char when[32] = "";
        std::strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S", std::gmtime(&now));
        /* the text may hold what a device or a file said, so no control character reaches the log */
        std::fprintf(f, "%s %s\n", when, escape_control(text).c_str());
        std::fclose(f);
    } catch (...) {
    }
}

}  // namespace pkcs11
}  // namespace tectrosigner
