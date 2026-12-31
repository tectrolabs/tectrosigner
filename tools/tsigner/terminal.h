/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <string>
#include <vector>

#include "tectrosigner/secret.h"

namespace tsigner {

/* Stops the process from writing a core dump (the limit for core files is 0, and on Linux the process is not dumpable),
 * so that a PIN in memory never goes to a file when the program crashes. tsigner calls it first thing. It does nothing
 * on Windows. It is for the program and never for the library or the PKCS#11 module, which belong to an application. */
void disable_core_dumps();

/* Reads one line without echo from the terminal. Returns false (with a message on standard error) if there is no
 * terminal or the secret is not 8 to 64 bytes. */
bool prompt_secret(const char *prompt, tectrosigner::Secret &out);

/* The first lines of a secrets file, at least min_lines and at most max_lines of them, each 8 to 64 bytes. "-" is
 * standard input. On macOS, Linux and FreeBSD the file must not be readable by others. The content is never printed. */
bool file_secrets(const std::string &path, int min_lines, int max_lines, std::vector<tectrosigner::Secret> &out);

/* Asks a question on the terminal and compares the answer with want. Returns false if there is no terminal
 * (and then prints no_terminal_message) or the answer differs. */
bool confirm_on_terminal(const std::string &question, const std::string &want, const char *no_terminal_message);

}  // namespace tsigner
