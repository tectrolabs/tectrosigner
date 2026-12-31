/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <csignal>
#include <functional>
#include <string>
#include <vector>

#include "console.h"
#include "options.h"
#include "tectrosigner/device.h"

namespace tsigner {

struct Context {
    Console &con;
    const Options &opt;
    const tectrosigner::PublicKeyFile &key;
    tectrosigner::Device &dev;
    /* stream stops when this returns true (the signal handler sets what it looks at) */
    std::function<bool()> stop_requested = [] { return false; };
};

/* What the first word after a command name must be, if the command takes words. */
enum class FirstArg {
    None,
    Slot,  /* a slot, 0 to 31 */
    Role,  /* user, admin or reset */
    Target /* user or admin */
};

/* One command of the program. The table of commands is the only list of them: the number of words, the check of the
 * first word, the function that runs it and the usage text all come from it. */
struct CommandSpec {
    const char *name;
    int arity; /* the number of words after the name */
    FirstArg first_arg;
    int (*run)(Context &, const std::vector<std::string> &); /* null for a command that needs no device */
    int help_order;   /* the place of help in the list of the usage text, 0 for no help */
    const char *help; /* the line of the usage text, with its line end */
};

/* All commands in the order of the usage text. */
const std::vector<CommandSpec> &command_table();

/* The command with this name that needs a device, or null. */
const CommandSpec *find_command(const std::string &name);

/* Checks the words of a command line without a device: the number of words, the options that fit the command and the
 * first word. Prints why and returns 2 when something is wrong, otherwise returns 0. cmd and args come after the key
 * file. */
int check_command_line(const Options &opt, const std::string &cmd, const std::vector<std::string> &args);

/* Checks the first word of a command (a slot is 0 to 31, login takes user, admin or reset).
 * Returns 0 if it is fine, otherwise prints why and returns 2. */
int check_arguments(const std::string &cmd, const std::vector<std::string> &args);

/* Runs one command and returns the exit code (0 good, 1 failed, 2 wrong use). */
int run_command(Context &ctx, const std::string &cmd, const std::vector<std::string> &args);

/* Sets the relogin callback of the Device from the options. With -f (a file, not "-") a command that is repeated in a
 * new session logs in again with the secret read from the file. Otherwise there is no callback, because a prompt or a
 * pipe cannot be read twice, and the command ends with status 36 and a note. */
void prepare_device(tectrosigner::Device &dev, const Options &opt);

/* -s is for entropy, noise, noise1 and noise2 together with -o. Any other use prints why and returns 2. */
int check_stats_option(const Options &opt, const std::string &cmd);

/* tsigner -l */
void list_devices_command(Console &con);

/* tsigner verify <pub> <file> <sig>: no device */
int verify_command(Console &con, const std::string &pub, const std::string &file, const std::string &sig);

}  // namespace tsigner
