/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "console.h"

#include <cstdarg>
#include <cstring>

#include <fcntl.h>
#ifdef _WIN32
#include <io.h>
#define TS_DUP _dup
#define TS_DUP2 _dup2
#define TS_CLOSE _close
#define TS_FDOPEN _fdopen
#else
#include <unistd.h>
#define TS_DUP dup
#define TS_DUP2 dup2
#define TS_CLOSE close
#define TS_FDOPEN fdopen
#endif

namespace tsigner {

Console::Console() : msg_(stdout) {}

Console::~Console() {
    if (data_fd_ >= 0) {
        TS_CLOSE(data_fd_);
    }
}

bool Console::divert(bool quiet) {
    return divert_to(1, quiet);
}

bool Console::divert_to(int fd, bool quiet) {
    std::fflush(stdout);
    data_fd_ = TS_DUP(fd);
    if (data_fd_ < 0) {
        std::fprintf(stderr, "cannot keep standard output\n");
        return false;
    }
#ifdef _WIN32
    _setmode(data_fd_, _O_BINARY);
#endif
    if (quiet) {
        msg_ = nullptr;
    } else {
        msg_ = stderr;
    }
    return true;
}

void Console::say(const char *fmt, ...) {
    if (!msg_) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    std::vfprintf(msg_, fmt, ap);
    va_end(ap);
}

FILE *Console::open_data(const std::string &path) {
    if (data_fd_ >= 0 && path == "/dev/stdout") {
        int d = TS_DUP(data_fd_);
        return d < 0 ? nullptr : TS_FDOPEN(d, "wb");
    }
    return std::fopen(path.c_str(), "wb");
}

}  // namespace tsigner
