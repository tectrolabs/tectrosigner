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
#include <string>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "core/key_file_warnings.h"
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
        /* The log is append only and private, and it is never opened through a link that somebody put in its place. It is
         * a regular file that only the user can use: a configuration file that others could change must not be able to
         * aim the module at a file (a script that runs at the next login) and have lines appended to it. A log that
         * does not follow this is not used, and stderr says why once for each path. */
        const char *why = nullptr;
#ifdef _WIN32
        HANDLE handle = INVALID_HANDLE_VALUE;
        {
            tectrosigner::detail::PrivateAttributes attributes;
            const std::wstring wide = tectrosigner::detail::to_wide(g_path);
            if (!wide.empty() && attributes.ok) {
                /* FILE_FLAG_OPEN_REPARSE_POINT: a link is opened itself and found below, and a new file is private */
                handle = CreateFileW(wide.c_str(), FILE_APPEND_DATA | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     &attributes.attributes, OPEN_ALWAYS,
                                     FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            }
        }
        if (handle == INVALID_HANDLE_VALUE) {
            return; /* as on the other systems, a log that cannot be opened is not written */
        }
        {
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(handle, &info)) {
                why = "it cannot be examined";
            } else if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                why = "it is a link";
            } else if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
                       GetFileType(handle) != FILE_TYPE_DISK) {
                why = "it is not a regular file";
            } else if (!tectrosigner::detail::owner_acceptable_of_handle(handle)) {
                why = "it is owned by another user";
            } else if ((tectrosigner::detail::world_rights_of_handle(handle) & 3) != 0) {
                why = "Everyone, Users or Authenticated Users can use it";
            } else {
                why = nullptr;
            }
        }
        if (why) {
            if (g_refused != g_path) { /* said once for each path, so the log of a busy module does not flood stderr */
                g_refused = g_path;
                std::fprintf(stderr, "tectrosigner-pkcs11: the log file %s is not used: %s\n",
                             escape_control(g_path).c_str(), why);
            }
            CloseHandle(handle);
            return;
        }
#else
        /* O_NONBLOCK keeps the open of a FIFO from waiting for a reader, the type is checked on the open file below. */
        const int fd = ::open(g_path.c_str(),
                              O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY, 0600);
        FILE *f = nullptr;
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) != 0) {
                why = "it cannot be examined";
            } else if (!S_ISREG(st.st_mode)) {
                why = "it is not a regular file";
            } else if ((st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
                why = "group or others can use it (chmod 600)";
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
        if (!f) {
            return;
        }
#endif
        const std::time_t now = std::time(nullptr);
        char when[32] = "";
        std::strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S", std::gmtime(&now));
        /* the text may hold what a device or a file said, so no control character reaches the log */
        const std::string line = std::string(when) + " " + escape_control(text) + "\n";
#ifdef _WIN32
        DWORD written = 0;
        WriteFile(handle, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
        CloseHandle(handle);
#else
        std::fwrite(line.data(), 1, line.size(), f);
        std::fclose(f);
#endif
    } catch (...) {
    }
}

}  // namespace pkcs11
}  // namespace tectrosigner
