/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/* Signs a file with the key in one slot of a TectroSigner PQ device.
 *
 *   sign_file <device.pub> <slot> <file> <signature file> [port]
 *
 * The user PIN is read from the first line of standard input. A real program should read it from a terminal without
 * echo (see tools/tsigner/terminal.cpp) and never from a command line argument. The signature is checked with
 * OpenSSL against the signing public key of the slot before sign() returns it, so a signature that is written is a valid one. */

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "tectrosigner/device.h"
#include "tectrosigner/discovery.h"
#include "tectrosigner/public_key_file.h"
#include "tectrosigner/secret.h"
#include "tectrosigner/serial_port.h"
#include "tectrosigner/status.h"

using namespace tectrosigner;

static bool read_file(const std::string &path, Bytes &out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

/* Reads the first line of standard input into a Secret. It reads with read(2) one byte at a time, so no copy of the PIN
 * stays in the buffer of stdio. Returns the length of the PIN. */
static size_t read_pin(Secret &line) {
    size_t length = 0;
    char c;
#ifdef _WIN32
    while (length < line.size() && _read(0, &c, 1) == 1 && c != '\n') {
#else
    while (length < line.size() && read(0, &c, 1) == 1 && c != '\n') {
#endif
        line.data()[length++] = static_cast<uint8_t>(c);
    }
    if (length > 0 && line.data()[length - 1] == '\r') {
        length--;
    }
    return length;
}

/* Does not replace a target that is a link or is read-only. Writes the bytes to a new temporary file in the folder of the
 * target, writes them to the disk, and renames the file over the target. The name of the temporary file is made by the
 * system and the file is created new, so a link that somebody planted cannot be followed. A failed step removes the
 * temporary file and leaves the old target as it was. */
static bool write_file(const std::string &path, const Bytes &data) {
#ifdef _WIN32
    const DWORD attributes = GetFileAttributesA(path.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES &&
        (attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_READONLY)) != 0) {
        return false; /* an existing target that is a link or read-only is not replaced */
    }
    const std::string temp = path + ".tmp" + std::to_string(GetCurrentProcessId());
    HANDLE file = CreateFileA(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    bool ok =
            WriteFile(file, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) && written == data.size();
    ok = ok && FlushFileBuffers(file);
    ok = CloseHandle(file) && ok;
    ok = ok && MoveFileExA(temp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING);
    if (!ok) {
        DeleteFileA(temp.c_str());
    }
    return ok;
#else
    struct stat existing;
    if (lstat(path.c_str(), &existing) == 0 && (S_ISLNK(existing.st_mode) || access(path.c_str(), W_OK) != 0)) {
        return false; /* an existing target that is a link or read-only is not replaced */
    }
    std::string temp = path + ".XXXXXX"; /* the folder of the target, and a name that does not exist yet */
    const int fd = mkstemp(&temp[0]);
    if (fd < 0) {
        return false;
    }
    size_t done = 0;
    bool ok = true;
    while (ok && done < data.size()) {
        const ssize_t n = write(fd, data.data() + done, data.size() - done);
        ok = n > 0;
        done += ok ? static_cast<size_t>(n) : 0;
    }
    ok = ok && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
    ok = ok && rename(temp.c_str(), path.c_str()) == 0;
    if (!ok) {
        unlink(temp.c_str());
    }
    return ok;
#endif
}

int main(int argc, char **argv) {
    if (argc < 5 || argc > 6) {
        std::fprintf(stderr, "usage: %s <device.pub> <slot> <file> <signature file> [port]\n", argv[0]);
        return 2;
    }
    const int slot = std::atoi(argv[2]);
    if (slot < 0 || slot >= kSlotCount) {
        std::fprintf(stderr, "the slot is a number from 0 to %d\n", kSlotCount - 1);
        return 2;
    }

    try {
        /* 1. The device key file. It also gives the serial. */
        const PublicKeyFile key = PublicKeyFile::load(argv[1]);

        /* 2. The serial port. Without a port the device is looked up by its serial (a system without a lookup needs the port here). */
        std::string port = argc == 6 ? argv[5] : "";
        if (port.empty()) {
            const FindResult found = find_port(key.serial());
            if (found.kind != FindResult::Found) {
                std::fprintf(stderr, "%s\n", found.message.c_str());
                return 1;
            }
            port = found.port;
        }
        std::unique_ptr<SerialPort> serial = SerialPort::open(port);

        /* 3. The session: the handshake with the device, then every command is encrypted. */
        std::unique_ptr<Device> device = Device::open(*serial, key);

        /* 4. The user PIN. Secret wipes its memory when it goes out of scope. */
        Secret typed(kSecretMaxBytes +
                     1); /* a Secret is wiped when it is destroyed, so no copy of the PIN stays behind */
        const size_t length = read_pin(typed);
        const Secret pin{ByteView(typed.data(), length)};
        typed.wipe();
        const LoginResult login = device->login(Role::User, pin);
        if (login.status == 31) {
            std::fprintf(stderr, "wrong user PIN, %d %s left\n", login.tries_left,
                         login.tries_left == 1 ? "try" : "tries");
            return 1;
        }
        if (login.status == 32) {
            std::fprintf(stderr, "the user PIN is blocked\n");
            return 1;
        }
        if (!login.ok()) {
            std::fprintf(stderr, "login refused: status %d (%s)\n", login.status, status_text(login.status));
            return 1;
        }

        /* 5. Sign. */
        Bytes message;
        if (!read_file(argv[3], message)) {
            std::fprintf(stderr, "cannot read %s\n", argv[3]);
            return 1;
        }
        const SignResult result = device->sign(slot, message);

        if (!write_file(argv[4], result.signature)) {
            std::fprintf(stderr, "cannot write %s\n", argv[4]);
            return 1;
        }
        std::printf("signature of %zu bytes written to %s\n", result.signature.size(), argv[4]);
        device->logout();
        return 0;
    } catch (const Error &e) {
        if (e.kind() == ErrorKind::DeviceStatus) {
            std::fprintf(stderr, "the device refused: status %d (%s)\n", e.status(), e.what());
        } else {
            std::fprintf(stderr, "error: %s\n", e.what());
        }
    } catch (const std::exception &e) {
        std::fprintf(stderr, "error: %s\n", e.what());
    }
    return 1;
}
