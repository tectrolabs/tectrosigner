/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace tsigner {

struct Options {
    bool list = false;      /* -l */
    bool yes = false;       /* -y */
    bool quiet = false;     /* -q */
    bool stats = false;     /* -s */
    bool version = false;   /* -V */
    bool use_admin = false; /* -A */
    std::string port;       /* -p */
    std::string out;        /* -o */
    std::string pinfile;    /* -f */
    bool have_out = false;
    bool have_pinfile = false;
    int count = 1; /* -n, blocks of 16000 bytes */
    bool have_count = false;
    int64_t bytes = -1; /* -b, -1 when not given */
};

struct Parsed {
    Options opt;
    std::vector<std::string> rest; /* the key file, the command and its arguments */
    int exit_code = 0;             /* not 0 when parsing failed (2) */
    bool show_usage = false;
};

/* Options come before the key file and the parsing stops at the first word that is not an option. */
Parsed parse_options(int argc, const char *const *argv);

/* A number of bytes with an optional suffix K, M, G or T (powers of 1024). Returns false if it is none or it is 0. */
bool parse_byte_count(const std::string &text, int64_t &out);

void print_usage();
/* The text of -V, with a line end after every line. */
std::string version_text();

}  // namespace tsigner
