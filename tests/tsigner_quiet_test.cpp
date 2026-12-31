/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* The standard output handling of tsigner (-q and -o /dev/stdout). test_quiet.sh runs it and checks the bytes. Argument
 * n is the normal mode, q the quiet mode, expect writes what the standard output must hold. */
#include <cstdio>
#include <cstring>
#include <string>

#include "console.h"

using tsigner::Console;

static const char kBefore[] = "text before the diversion\n";

static void make_data(unsigned char *d, size_t n) {
    for (size_t i = 0; i < n; i++) {
        d[i] = static_cast<unsigned char>(i * 7 + 1);
    }
}

static bool put(Console &con, size_t n) {
    static unsigned char data[100000];
    make_data(data, sizeof data);
    FILE *f = con.open_data("/dev/stdout");
    if (!f) {
        return false;
    }
    bool ok = std::fwrite(data, 1, n, f) == n;
    std::fclose(f);
    return ok;
}

int main(int argc, char **argv) {
    const std::string mode = argc > 1 ? argv[1] : "n";
    if (mode == "expect") {
        static unsigned char data[100000];
        make_data(data, sizeof data);
        std::fputs(kBefore, stdout);
        std::fwrite(data, 1, sizeof data, stdout);
        std::fwrite(data, 1, 10, stdout);
        return 0;
    }
    Console con;
    std::fputs(kBefore, stdout); /* goes to the real standard output, before the diversion */
    if (!con.divert(mode == "q")) {
        return 1;
    }
    con.say("message one\n");
    if (!put(con, 100000)) {
        return 1;
    }
    con.say("message two\n");
    std::fprintf(stderr, "error text\n");
    if (!put(con, 10)) {
        return 1;
    }
    con.say("message three");
    return 0;
}
