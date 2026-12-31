/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* The usage text. The list of commands comes from the command table, so it cannot differ from what runs. The
 * details of every option and command are in docs/tsigner.md. */

#include <cstdio>
#include <string>

#include "commands.h"
#include "tectrosigner/version.h"

namespace tsigner {

namespace {

/* The lines that describe each command, from the command table. */
std::string commands_help() {
    std::string text;
    for (int order = 1;; order++) {
        bool found = false;
        for (const CommandSpec &c : command_table()) {
            if (c.help_order != order) {
                continue;
            }
            text += c.help;
            found = true;
        }
        if (!found) {
            break;
        }
    }
    return text;
}

const char *const kOptionsHelp =
        "  -f file   file with the secrets, one line per secret, \"-\" is stdin\n"
        "  -y        do not ask to confirm delete and factory-reset\n"
        "  -A        use the admin PIN for list and pubkey\n"
        "  -l        list the devices on USB and exit\n"
        "  -p port   serial port, for example /dev/cuaU0 or COM5 (default: find it)\n"
        "  -o file   write the random data, signing public key or signature to a file\n"
        "  -n count  blocks of 16000 bytes of random data (default 1)\n"
        "  -b bytes  bytes of random data, for example 64K or 10G\n"
        "  -s        print statistics after random data written with -o\n"
        "  -q        quiet: nothing on standard output, errors on standard error\n"
        "  -V        show how this build was made and exit\n";

}  // namespace

void print_usage() {
    const std::string text = std::string("\ntsigner ") + tectrosigner::version() +
                             ": command-line tool for the TectroSigner PQ post-quantum signing device\n\n"
                             "usage: tsigner [options] <device.pub> <command> [arguments]\n"
                             "       tsigner -l | -V | verify <pub> <file> <sig>\n"
                             "commands:\n" +
                             commands_help() + "options:\n" + kOptionsHelp + "details: docs/tsigner.md\n";
    std::fputs(text.c_str(), stderr);
}

}  // namespace tsigner
