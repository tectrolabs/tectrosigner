/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* What the command files share: files, logins and the report of a failed call. */

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "commands_impl.h"
#include "terminal.h"
#include "crypto/crypto.h"
#include "tectrosigner/status.h"

namespace tsigner {

using namespace tectrosigner;

int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count();
}

std::string hex(const uint8_t *p, size_t n) {
    static const char *d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) {
        s += d[p[i] >> 4];
        s += d[p[i] & 15];
    }
    return s;
}

std::string sha256_hex(const Bytes &b) {
    const auto h = crypto::sha256(b);
    return hex(h.data(), h.size());
}

void explain(const char *what, const std::exception &e) {
    /* the library names the command the same way, so the name is not said twice */
    const std::string prefix = std::string(what) + ": ";
    const std::string text = e.what();
    const bool named = text.compare(0, prefix.size(), prefix) == 0;
    std::fprintf(stderr, "%s%s\n", named ? "" : prefix.c_str(), text.c_str());
}

std::string tries_left_text(int tries) {
    return std::to_string(tries) + (tries == 1 ? " try left" : " tries left");
}

int slot_fail(const char *what, int st) {
    if (st >= 0) {
        std::fprintf(stderr, "%s: status %d (%s)\n", what, st, status_text(st));
    }
    return 1;
}

const char *role_name(Role r) {
    return r == Role::User ? "user PIN" : r == Role::Admin ? "admin PIN" : "reset code";
}

int parse_slot(const std::string &a) {
    char *e = nullptr;
    long v = std::strtol(a.c_str(), &e, 10);
    if (a.empty() || *e != 0 || v < 0 || v >= kSlotCount) {
        return -1;
    }
    return static_cast<int>(v);
}

bool read_file(const std::string &path, Bytes &out) {
#ifdef _WIN32
    /* Windows refuses to open a folder like a file (the error says "Permission denied"), so the type is checked first,
     * and the message is the same as on the other systems. */
    const DWORD attributes = GetFileAttributesA(path.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        std::fprintf(stderr,
                     "cannot read %s: it is not a regular file (a device, a pipe or a folder cannot be used here)\n",
                     path.c_str());
        return false;
    }
    FILE *f = std::fopen(path.c_str(), "rb");
    if (!f) {
        std::fprintf(stderr, "cannot open %s: %s\n", path.c_str(), std::strerror(errno));
        return false;
    }
    /* only a file on a disk: not a console, a pipe or a device such as NUL */
    const HANDLE handle = reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(f)));
    if (GetFileType(handle) != FILE_TYPE_DISK) {
        std::fprintf(stderr, "cannot read %s: it is not a regular file\n", path.c_str());
        std::fclose(f);
        return false;
    }
#else
    /* The file is opened first and the open file is checked, so the check and the read are about the same file. A
     * device such as /dev/zero would give data for ever, and a pipe would wait for ever. */
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        std::fprintf(stderr, "cannot open %s: %s\n", path.c_str(), std::strerror(errno));
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        std::fprintf(stderr,
                     "cannot read %s: it is not a regular file (a device, a pipe or a folder cannot be used here)\n",
                     path.c_str());
        ::close(fd);
        return false;
    }
    FILE *f = fdopen(fd, "rb");
    if (!f) {
        std::fprintf(stderr, "cannot open %s: %s\n", path.c_str(), std::strerror(errno));
        ::close(fd);
        return false;
    }
#endif
    const long max = 1L << 30;
    long n = -1;
    if (std::fseek(f, 0, SEEK_END) != 0 || (n = std::ftell(f)) < 0 || n > max || std::fseek(f, 0, SEEK_SET) != 0) {
        std::fprintf(stderr, "cannot read %s (a regular file of at most 1 GiB is needed)\n", path.c_str());
        std::fclose(f);
        return false;
    }
    out.assign(static_cast<size_t>(n), 0);
    if (n > 0 && std::fread(out.data(), 1, out.size(), f) != out.size()) {
        std::fprintf(stderr, "cannot read %s\n", path.c_str());
        std::fclose(f);
        return false;
    }
    std::fclose(f);
    return true;
}

namespace {

/* Writes all the bytes to f and makes sure that they are on their way to the disk. Returns the reason, empty when it
 * worked. */
std::string write_all(FILE *f, const Bytes &b) {
    if (!b.empty() && std::fwrite(b.data(), 1, b.size(), f) != b.size()) {
        return std::strerror(errno);
    }
    if (std::fflush(f) != 0) {
        return std::strerror(errno);
    }
#ifndef _WIN32
    if (fsync(fileno(f)) != 0 && errno != EINVAL && errno != ENOTSUP) {
        return std::strerror(errno);
    }
#endif
    return "";
}

}  // namespace

bool check_output_path(const std::string &path) {
    std::string why;
#ifdef _WIN32
    const DWORD attributes = GetFileAttributesA(path.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        why = "it is a link, and links are not followed. Name the file itself";
    } else if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        why = "it is a folder, name a file";
    } else if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_READONLY) != 0) {
        why = "it is read-only. Remove it or make it writable first";
    } else if (attributes == INVALID_FILE_ATTRIBUTES) {
        const size_t slash = path.find_last_of("/\\");
        const std::string folder = slash == std::string::npos ? "." : path.substr(0, slash == 0 ? 1 : slash);
        const DWORD fa = GetFileAttributesA(folder.c_str());
        if (fa == INVALID_FILE_ATTRIBUTES || (fa & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            why = "the folder " + folder + " does not exist";
        }
    }
#else
    struct stat link_info;
    if (lstat(path.c_str(), &link_info) == 0 && S_ISLNK(link_info.st_mode)) {
        why = "it is a symbolic link, and links are not followed. Name the file itself";
    } else if (stat(path.c_str(), &link_info) == 0) {
        if (S_ISDIR(link_info.st_mode)) {
            why = "it is a folder, name a file";
        } else if (S_ISREG(link_info.st_mode) && access(path.c_str(), W_OK) != 0) {
            why = "it exists and you may not write it (it is read-only). Remove it or make it writable first";
        }
    } else if (errno == ENOENT) {
        /* a new file: the folder must exist and be writable, because the file is made there */
        std::string folder = ".";
        const size_t slash = path.rfind('/');
        if (slash != std::string::npos) {
            folder = slash == 0 ? "/" : path.substr(0, slash);
        }
        struct stat fst;
        if (stat(folder.c_str(), &fst) != 0 || !S_ISDIR(fst.st_mode)) {
            why = "the folder " + folder + " does not exist";
        } else if (access(folder.c_str(), W_OK | X_OK) != 0) {
            why = "you may not write in the folder " + folder;
        }
    }
#endif
    if (!why.empty()) {
        std::fprintf(stderr, "cannot write %s: %s\n", path.c_str(), why.c_str());
        return false;
    }
    return true;
}

bool write_file(const std::string &path, const Bytes &b) {
    std::string why;
#ifdef _WIN32
    /* The target is not a link and not read-only. A temporary file is created new next to it (so a link that somebody
     * planted under that name is not followed), written to the disk and renamed over the target. */
    const DWORD attributes = GetFileAttributesA(path.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        why = "it is a link, and links are not followed. Name the file itself";
    } else if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_READONLY) != 0) {
        why = "it is read-only. Remove it or make it writable first";
    } else {
        const std::string temp = path + ".tmp" + std::to_string(static_cast<long>(GetCurrentProcessId()));
        HANDLE file = CreateFileA(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                  FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            why = "cannot make the temporary file";
        } else {
            DWORD written = 0;
            bool ok = b.empty() || (WriteFile(file, b.data(), static_cast<DWORD>(b.size()), &written, nullptr) &&
                                    written == b.size());
            ok = ok && FlushFileBuffers(file);
            ok = CloseHandle(file) && ok;
            if (!ok) {
                why = "cannot write the temporary file";
            } else if (!MoveFileExA(temp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) {
                why = "cannot replace the file";
            }
            if (!why.empty()) {
                DeleteFileA(temp.c_str());
            }
        }
    }
#else
    /* A device, a pipe and the like are written to directly (a rename would replace the file of the system). */
    struct stat link_info;
    if (lstat(path.c_str(), &link_info) == 0 && S_ISLNK(link_info.st_mode)) {
        why = "it is a symbolic link, and links are not followed. Name the file itself";
    }
    struct stat target;
    const bool exists = why.empty() && stat(path.c_str(), &target) == 0;
    if (!why.empty()) {
        /* refused, nothing is written */
    } else if (exists && S_ISREG(target.st_mode) && access(path.c_str(), W_OK) != 0) {
        why = "it exists and you may not write it (it is read-only). Remove it or make it writable first";
    } else if (exists && !S_ISREG(target.st_mode)) {
        FILE *f = std::fopen(path.c_str(), "wb");
        if (!f) {
            why = std::strerror(errno);
        } else {
            why = write_all(f, b);
            if (std::fclose(f) != 0 && why.empty()) {
                why = std::strerror(errno);
            }
        }
    } else {
        /* A temporary file in the same folder, every step checked, then a rename over the target. The target is replaced
         * and never written through, so a link in its place is replaced and not followed, and a failure leaves the old
         * file as it was. */
        std::string folder = ".";
        const size_t slash = path.rfind('/');
        if (slash != std::string::npos) {
            folder = slash == 0 ? "/" : path.substr(0, slash);
        }
        std::string temp = folder + (folder == "/" ? "" : "/") + ".tsigner-write-XXXXXX";
        const int fd = mkstemp(&temp[0]);
        if (fd < 0) {
            why = std::strerror(errno);
        } else {
            mode_t mode = 0;
            if (exists) {
                mode = target.st_mode & 07777;
            } else {
                const mode_t mask = umask(0);
                umask(mask);
                mode = 0666 & ~mask;
            }
            FILE *f = fdopen(fd, "wb");
            if (!f) {
                why = std::strerror(errno);
                close(fd);
            } else {
                if (fchmod(fd, mode) != 0) {
                    why = std::strerror(errno);
                }
                if (why.empty()) {
                    why = write_all(f, b);
                }
                if (std::fclose(f) != 0 && why.empty()) {
                    why = std::strerror(errno);
                }
            }
            if (why.empty() && std::rename(temp.c_str(), path.c_str()) != 0) {
                why = std::strerror(errno);
            }
            if (!why.empty()) {
                unlink(temp.c_str());
            }
        }
    }
#endif
    if (!why.empty()) {
        std::fprintf(stderr, "cannot write %s: %s\n", path.c_str(), why.c_str());
        return false;
    }
    return true;
}

bool one_secret(Context &c, Role role, Secret &out) {
    if (c.opt.have_pinfile) {
        std::vector<Secret> v;
        if (!file_secrets(c.opt.pinfile, 1, 3, v)) {
            return false;
        }
        const size_t idx = v.size() >= 3 ? static_cast<size_t>(role) : 0;
        out = std::move(v[idx]);
        return true;
    }
    const std::string prompt = std::string("Enter the ") + role_name(role) + ": ";
    return prompt_secret(prompt.c_str(), out);
}

int session_login(Context &c, Role role, int *tries, int64_t *ms) {
    Secret s;
    if (!one_secret(c, role, s)) {
        return -1;
    }
    const int64_t t0 = now_ms();
    LoginResult l;
    try {
        l = c.dev.login(role, s);
    } catch (const std::exception &e) {
        explain("login", e);
        return -1;
    }
    if (ms) {
        *ms = now_ms() - t0;
    }
    if (tries) {
        *tries = l.tries_left;
    }
    return l.status;
}

int need_login(Context &c, bool admin) {
    const Role role = (admin || c.opt.use_admin) ? Role::Admin : Role::User;
    int tries = 0;
    const int st = session_login(c, role, &tries, nullptr);
    if (st == 0) {
        return 0;
    }
    if (st == 31) {
        std::fprintf(stderr, "wrong %s, %s\n", role_name(role), tries_left_text(tries).c_str());
    } else if (st == 32) {
        std::fprintf(stderr, "the %s is BLOCKED\n", role_name(role));
    } else if (st > 0) {
        std::fprintf(stderr, "login refused: status %d (%s)\n", st, status_text(st));
    }
    return 1;
}

bool two_secrets(Context &c, const char *name1, const char *name2, Secret &a, Secret &b) {
    if (c.opt.have_pinfile) {
        std::vector<Secret> v;
        if (!file_secrets(c.opt.pinfile, 2, 2, v)) {
            return false;
        }
        a = std::move(v[0]);
        b = std::move(v[1]);
        return true;
    }
    Secret again;
    if (!prompt_secret((std::string("Enter the ") + name1 + ": ").c_str(), a)) {
        return false;
    }
    if (!prompt_secret((std::string("Enter the ") + name2 + ": ").c_str(), b)) {
        return false;
    }
    if (!prompt_secret((std::string("Enter the ") + name2 + " again: ").c_str(), again) || again.size() != b.size() ||
        std::memcmp(again.data(), b.data(), b.size()) != 0) {
        std::fprintf(stderr, "the two entries of the %s differ\n", name2);
        return false;
    }
    return true;
}

bool same_secret(const Secret &a, const Secret &b) {
    return a.size() == b.size() && std::memcmp(a.data(), b.data(), a.size()) == 0;
}

bool confirm_delete(Context &c, const char *what, int slot) {
    if (c.opt.yes) {
        return true;
    }
    char q[200];
    std::snprintf(q, sizeof q, "%s Type the slot number (%d) to confirm: ", what, slot);
    return confirm_on_terminal(q, std::to_string(slot), "no terminal to ask on, use -y to delete without asking");
}

}  // namespace tsigner
