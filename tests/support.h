/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* What the tests share: the count of checks, the summary, and helpers for files and temporary folders. It needs nothing
 * but the standard library. Keys for the fake device are in keys.h. */
#pragma once

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>
#include <string>
#include <system_error>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace tstest {

inline int g_fail = 0;
inline int g_checks = 0;

/* Counts a check. A failed check prints what it was about. */
inline void check(bool ok, const std::string &what) {
    g_checks++;
    if (!ok) {
        g_fail++;
        std::fprintf(stderr, "FAIL %s\n", what.c_str());
    }
}

/* Prints "PASS name (N checks, M failed)", or FAIL, and returns the exit code of the test. */
inline int summary(const char *name) {
    std::printf("%s %s (%d checks, %d failed)\n", g_fail ? "FAIL" : "PASS", name, g_checks, g_fail);
    return g_fail ? 1 : 0;
}

/* Everything that was written to a stream, from its start. */
inline std::string slurp(std::FILE *f) {
    std::fflush(f);
    std::rewind(f);
    std::string s;
    char buf[4096];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) {
        s.append(buf, n);
    }
    return s;
}

/* The whole content of a file, empty when it cannot be read. */
inline std::string read_file(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

inline void write_file(const std::string &path, const void *data, size_t size) {
    std::ofstream f(path, std::ios::binary);
    f.write(static_cast<const char *>(data), static_cast<std::streamsize>(size));
}

/* Sets the mode of a file or folder that a test made: 0600 for a file and 0700 for a folder, whatever the umask of the
 * process is. Device key files and the folders with them must be private, and the product refuses them otherwise. A
 * system without modes (Windows) keeps what it has. */
inline void make_private(const std::string &path) {
#ifndef _WIN32
    std::error_code ec;
    chmod(path.c_str(), std::filesystem::is_directory(path, ec) ? 0700 : 0600);
#else
    (void)path;
#endif
}

/* A new private folder in the temporary folder of the system. It works on every platform, where a fixed path like /tmp
 * does not exist (Windows). The path has forward slashes. An empty string means that no folder was made. */
inline std::string make_temp_dir(const std::string &prefix) {
    namespace fs = std::filesystem;
#ifndef _WIN32
    /* Every test that makes files goes through here. The umask 002 of a Linux account makes new files group writable, and
     * a test that relies on the umask of the machine where it was written fails on another one. So the tests run with
     * the looser umask, and a file that must be private has to be made private on purpose (make_private). */
    umask(002);
#endif
    std::error_code ec;
    const fs::path base = fs::temp_directory_path(ec);
    if (ec) {
        return std::string();
    }
    std::random_device rd;
    for (int i = 0; i < 100; i++) {
        const fs::path p = base / (prefix + std::to_string(rd()));
        ec.clear();
        if (fs::create_directory(p, ec) && !ec) {
            fs::permissions(p, fs::perms::owner_all, ec); /* private where the system has modes, no effect elsewhere */
            return p.generic_string();
        }
    }
    return std::string();
}

/* Removes a folder and everything in it. It works on every platform (the `rm` command does not exist on Windows), and
 * it makes read-only files and folders writable first, as a test makes a key file private with a read-only mode. Returns
 * false when something is left. */
inline bool remove_tree(const std::string &path) {
    namespace fs = std::filesystem;
    if (path.empty()) {
        return true;
    }
    std::error_code ec;
    if (!fs::exists(fs::path(path), ec)) {
        return true;
    }
    fs::permissions(path, fs::perms::owner_all, fs::perm_options::add, ec);
    for (fs::recursive_directory_iterator it(fs::path(path), fs::directory_options::skip_permission_denied, ec), end;
         !ec && it != end; it.increment(ec)) {
        std::error_code e2;
        if (!it->is_symlink(e2)) {
            fs::permissions(it->path(), fs::perms::owner_all, fs::perm_options::add, e2);
        }
    }
    ec.clear();
    fs::remove_all(fs::path(path), ec);
    return !ec && !fs::exists(fs::path(path), ec);
}

}  // namespace tstest
