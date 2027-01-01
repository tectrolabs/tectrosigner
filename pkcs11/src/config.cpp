/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "config.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>

#include "branding.h"
#include "core/key_file_warnings.h"
#include "tectrosigner/status.h"
#include "tectrosigner/transport.h"

#if defined(__linux__)
#include <sys/auxv.h>
#endif
#ifndef _WIN32
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace tectrosigner {
namespace pkcs11 {
namespace {

constexpr size_t kMaxConfigFileBytes = 65536; /* a configuration file of the module is a few lines */

std::string trim(const std::string &s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) {
        a++;
    }
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) {
        b--;
    }
    return s.substr(a, b - a);
}

std::string lower(std::string s) {
    for (char &c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::atomic<int> g_environment_override{-1}; /* -1: ask the system, 0: not trusted, 1: trusted (for tests) */

/* True when the process runs with more rights than the user who started it (setuid or setgid). The environment then
 * belongs to somebody else, so it must not name the configuration file, the key folders or the home folder. */
bool process_is_privileged() {
#if defined(_WIN32)
    return false;
#elif defined(__linux__)
    return getauxval(AT_SECURE) != 0;
#elif defined(__APPLE__) || defined(__FreeBSD__)
    return issetugid() != 0;
#else
    return getuid() != geteuid() || getgid() != getegid();
#endif
}

const char *env(const char *name) {
    const int forced = g_environment_override.load();
    if (forced == 0 || (forced < 0 && process_is_privileged())) {
        return nullptr;
    }
    const char *v = std::getenv(name);
    return (v && *v) ? v : nullptr;
}

std::string expand_home(const std::string &p) {
    if (p.size() >= 2 && p[0] == '~' && (p[1] == '/' || p[1] == '\\')) {
        const char *home = env("HOME");
        if (!home) {
            home = env("USERPROFILE");
        }
        if (home) {
            return std::string(home) + p.substr(1);
        }
    }
    return p;
}

}  // namespace

void Config::set_environment_trusted_for_test(int trusted) {
    g_environment_override.store(trusted);
}

Config Config::parse(const std::string &text) {
    Config c;
    std::istringstream in(text);
    std::string line;
    int number = 0;
    while (std::getline(in, line)) {
        number++;
        line = trim(line);
        if (line.empty() || line[0] == '#') {
            continue;
        }
        const size_t eq = line.find('=');
        if (eq == std::string::npos) {
            c.problems.push_back("line " + std::to_string(number) + ": no '=' in the line");
            continue;
        }
        const std::string name = trim(line.substr(0, eq));
        const std::string value = expand_home(trim(line.substr(eq + 1)));
        if (value.empty()) {
            c.problems.push_back("line " + std::to_string(number) + ": no value for " + name);
        } else if (name == "keys" || name == "key") {
            c.key_paths.push_back(value);
        } else if (name == "log") {
            c.log_path = value;
        } else if (name.compare(0, 5, "port ") == 0 || name.compare(0, 5, "port\t") == 0) {
            const std::string serial = lower(trim(name.substr(5)));
            if (serial.size() != 16) {
                c.problems.push_back("line " + std::to_string(number) + ": a serial has 16 characters");
            } else {
                c.ports[serial] = value;
            }
        } else {
            c.problems.push_back("line " + std::to_string(number) + ": unknown setting " + name);
        }
    }
    return c;
}

Config Config::load_default() {
    Config c;
    std::vector<std::string> candidates;
    const std::string unix_name = std::string(branding::kConfigFolderUnix) + "/" + branding::kConfigFileName;
    const std::string system_name = std::string(branding::kConfigFolderSystem) + "/" + branding::kConfigFileName;
    if (const char *f = env(branding::kEnvConfigFile)) {
        candidates.push_back(f);
    } else {
#ifdef _WIN32
        std::string win = system_name;
        std::replace(win.begin(), win.end(), '/', '\\');
        if (const char *a = env("APPDATA")) {
            candidates.push_back(std::string(a) + "\\" + win);
        }
        if (const char *a = env("PROGRAMDATA")) {
            candidates.push_back(std::string(a) + "\\" + win);
        }
#else
        if (const char *x = env("XDG_CONFIG_HOME")) {
            candidates.push_back(std::string(x) + "/" + unix_name);
        }
        if (const char *h = env("HOME")) {
            candidates.push_back(std::string(h) + "/.config/" + unix_name);
#ifdef __APPLE__
            candidates.push_back(std::string(h) + "/Library/Application Support/" + system_name);
#endif
        }
        candidates.push_back("/etc/" + unix_name);
#endif
    }
    for (const std::string &path : candidates) {
        std::error_code ec;
        const fs::file_status status = fs::symlink_status(path, ec);
        if (ec || !fs::exists(status)) {
            continue;
        }
        /* The first file that exists is the configuration. It is checked and read through one handle: a regular file, no
         * link, owned by the user or by root, and not writable by anybody else, in a folder that
         * nobody else can write. A file that fails is not used, and the
         * reason goes to the log (once the log is known, which it is not when the refused file names it) and to stderr. */
        /* The folder is checked first: somebody who can write it could put another file in the place of this one, and
         * with it another log, key folder or port. */
        KeyFileRead read;
        read.problem = check_parent_folder(path, "configuration file");
        if (read.problem.empty()) {
            read = read_checked_file(path, FileRules{"configuration file", "644", kMaxConfigFileBytes, false});
        }
        if (!read.problem.empty()) {
            c.problems.push_back(read.problem);
            std::fprintf(stderr, "tectrosigner-pkcs11: the configuration file is not used: %s\n", read.problem.c_str());
        } else {
            c = parse(read.pem);
        }
        break;
    }
    if (const char *k = env(branding::kEnvKeys)) {
#ifdef _WIN32
        const char sep = ';';
#else
        const char sep = ':';
#endif
        std::istringstream in(k);
        std::string part;
        while (std::getline(in, part, sep)) {
            part = expand_home(trim(part));
            if (!part.empty()) {
                c.key_paths.push_back(part);
            }
        }
    }
    return c;
}

std::vector<PublicKeyFile> Config::load_keys(std::vector<std::string> &problems_out) const {
    std::vector<PublicKeyFile> out;
    std::set<std::string> seen;
    auto add = [&](PublicKeyFile k, const std::string &where) {
        if (!seen.insert(k.serial()).second) {
            problems_out.push_back(where + ": the serial " + k.serial() + " is already known, the first file is used");
            return;
        }
        out.push_back(std::move(k));
    };
    for (const PublicKeyFile &k : keys) {
        add(k, "preloaded key");
    }

    auto add_file = [&](const fs::path &p, bool alone) {
        try {
            if (alone) {
                /* a file that was named alone is not inside a folder that was checked, so its own folder is checked */
                const std::string parent_problem = check_parent_folder(p.string());
                if (!parent_problem.empty()) {
                    problems_out.push_back(parent_problem);
                    return;
                }
            }
            /* the file is checked and read through one handle, and a refused file is not used */
            const KeyFileRead read = read_key_file(p.string());
            if (!read.problem.empty()) {
                problems_out.push_back(read.problem);
                return;
            }
            PublicKeyFile key = PublicKeyFile::from_pem(read.pem, p.string());
            for (const std::string &w : read.warnings) {
                problems_out.push_back(w); /* the file is used anyway */
            }
            add(std::move(key), p.string());
        } catch (const std::exception &e) {
            problems_out.push_back(p.string() + ": " + e.what());
        }
    };
    for (const std::string &path : key_paths) {
        std::error_code ec;
        std::error_code lec;
        if (fs::is_symlink(fs::symlink_status(path, lec))) {
            problems_out.push_back("refused: " + path +
                                   " is a symbolic link. Links are not followed, use the file or folder itself");
        } else if (fs::is_directory(path, ec)) {
            const KeysFolderCheck check = check_keys_folder(path);
            if (!check.refusal.empty()) {
                problems_out.push_back(check.refusal);
                continue;
            }
            for (const std::string &w : check.warnings) {
                problems_out.push_back(w);
            }
            std::vector<fs::path> files;
            for (fs::directory_iterator it(path, ec), end; !ec && it != end; it.increment(ec)) {
                std::error_code e2;
                if (lower(it->path().extension().string()) == ".pub" && it->is_symlink(e2)) {
                    problems_out.push_back("refused: " + it->path().string() +
                                           " is a symbolic link. Links are not followed, use the file itself");
                    continue;
                }
                if (!it->is_regular_file(e2)) {
                    continue;
                }
                if (lower(it->path().extension().string()) == ".pub") {
                    files.push_back(it->path());
                }
            }
            std::sort(files.begin(), files.end());
            for (const fs::path &f : files) {
                add_file(f, false);
            }
        } else if (fs::is_regular_file(path, ec)) {
            add_file(path, true);
        } else {
            problems_out.push_back(path + ": no such file or folder");
        }
    }
    return out;
}

}  // namespace pkcs11
}  // namespace tectrosigner
