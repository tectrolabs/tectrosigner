/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* The command table, the checks of a command line and the dispatch of a command. */

#include "commands.h"

#include <cstdio>

#include "commands_impl.h"
#include "terminal.h"
#include "tectrosigner/status.h"

namespace tsigner {

using namespace tectrosigner;

void prepare_device(Device &dev, const Options &opt) {
    if (!opt.have_pinfile || opt.pinfile == "-") {
        dev.set_relogin_callback(nullptr);
        return;
    }
    const std::string path = opt.pinfile; /* a copy, the callback outlives the options of one run */
    dev.set_relogin_callback([path](Role role, Secret &out) {
        std::vector<Secret> v;
        if (!file_secrets(path, 1, 3, v)) {
            return false;
        }
        const size_t idx = v.size() >= 3 ? static_cast<size_t>(role) : 0;
        out = std::move(v[idx]);
        return true;
    });
}

int check_stats_option(const Options &opt, const std::string &cmd) {
    if (!opt.stats) {
        return 0;
    }
    if (cmd == "stream") {
        std::fprintf(stderr, "stream has no statistics, it takes no -s\n");
        return 2;
    }
    if (!opt.have_out || (cmd != "entropy" && cmd != "noise" && cmd != "noise1" && cmd != "noise2")) {
        std::fprintf(stderr, "-s works only with entropy, noise, noise1 and noise2 together with -o\n");
        return 2;
    }
    return 0;
}

const std::vector<CommandSpec> &command_table() {
    static const std::vector<CommandSpec> table = {
            {"info", 0, FirstArg::None, cmd_info, 1,
             "  info                          device, firmware, state and flags\n"},
            {"health", 0, FirstArg::None, cmd_health, 2,
             "  health                        run the health test, status 0 is good\n"},
            {"entropy", 0, FirstArg::None, cmd_entropy, 3,
             "  entropy|noise|noise1|noise2   random data: -n blocks or -b bytes, -o file\n"},
            {"noise", 0, FirstArg::None, cmd_noise, 0, ""},
            {"noise1", 0, FirstArg::None, cmd_noise1, 0, ""},
            {"noise2", 0, FirstArg::None, cmd_noise2, 0, ""},
            {"stream", 0, FirstArg::None, cmd_stream, 4,
             "  stream                        entropy to standard output until interrupted\n"},
            {"init", 0, FirstArg::None, cmd_init, 5,
             "  init                          set the user PIN, admin PIN and reset code\n"},
            {"login", 1, FirstArg::Role, cmd_login, 6,
             "  login user|admin|reset        check one secret, no login is kept\n"},
            {"logout", 0, FirstArg::None, cmd_logout, 7,
             "  logout                        clear the logins of this session\n"},
            {"list", 0, FirstArg::None, cmd_list, 8,
             "  list                          the keys: slot, flags, label and creation time\n"},
            {"pubkey", 1, FirstArg::Slot, cmd_pubkey, 9,
             "  pubkey <slot>                 the signing public key of a slot, -o file writes it\n"},
            {"keygen", 2, FirstArg::Slot, cmd_keygen, 10,
             "  keygen <slot> <label>         make an ML-DSA-87 key in an empty slot\n"},
            {"label", 2, FirstArg::Slot, cmd_label, 11, "  label <slot> <label>          change a label\n"},
            {"delete", 1, FirstArg::Slot, cmd_delete, 12,
             "  delete <slot>                 delete a key (the slot is unlocked by delete itself)\n"},
            {"sign", 2, FirstArg::Slot, cmd_sign, 13,
             "  sign <slot> <file>            sign a file, -o file writes the signature\n"},
            {"passwd", 0, FirstArg::None, cmd_passwd, 15, "  passwd                        change the user PIN\n"},
            {"unblock", 1, FirstArg::Target, cmd_unblock, 16,
             "  unblock user|admin            set a new user PIN, or reset the admin PIN counter\n"},
            {"factory-reset", 0, FirstArg::None, cmd_factory_reset, 17,
             "  factory-reset                 ERASE every key and secret\n"},
            {"verify", 3, FirstArg::None, nullptr, 14,
             "  verify <pub> <file> <sig>     check a signature, no device needed\n"},
    };
    return table;
}

const CommandSpec *find_command(const std::string &name) {
    for (const CommandSpec &c : command_table()) {
        if (c.run && name == c.name) {
            return &c;
        }
    }
    return nullptr;
}

namespace {

bool is_random_command(const std::string &cmd) {
    return cmd == "entropy" || cmd == "noise" || cmd == "noise1" || cmd == "noise2";
}

bool first_arg_fits(FirstArg kind, const std::string &word) {
    switch (kind) {
        case FirstArg::Role:
            return word == "user" || word == "admin" || word == "reset";
        case FirstArg::Target:
            return word == "user" || word == "admin";
        case FirstArg::Slot:
            return parse_slot(word) >= 0;
        default:
            return true;
    }
}

void say_slot_range() {
    std::fprintf(stderr, "the slot is a number from 0 to %d\n", kSlotCount - 1);
}

}  // namespace

int check_command_line(const Options &opt, const std::string &cmd, const std::vector<std::string> &args) {
    const CommandSpec *spec = find_command(cmd);
    if (opt.count < 1 || !spec || static_cast<int>(args.size()) != spec->arity) {
        print_usage();
        return 2;
    }

    /* the first rule that applies decides */
    const struct {
        bool applies;
        const char *message;
    } refusals[] = {
            {opt.bytes >= 0 && opt.have_count, "-n and -b cannot be used together"},
            {opt.bytes >= 0 && !is_random_command(cmd), "-b works only with entropy, noise, noise1 and noise2"},
    };

    for (const auto &r : refusals) {
        if (!r.applies) {
            continue;
        }
        std::fprintf(stderr, "%s\n", r.message);
        return 2;
    }
    if (int bad = check_stats_option(opt, cmd)) {
        return bad;
    }
    if (cmd == "stream" && (opt.have_count || opt.bytes >= 0 || opt.have_out)) {
        std::fprintf(stderr, "stream runs until it is interrupted, it takes no -n, -b or -o\n");
        return 2;
    }
    return check_arguments(cmd, args);
}

int check_arguments(const std::string &cmd, const std::vector<std::string> &args) {
    const CommandSpec *spec = find_command(cmd);
    if (!spec || spec->first_arg == FirstArg::None || first_arg_fits(spec->first_arg, args[0])) {
        return 0;
    }
    if (spec->first_arg == FirstArg::Slot) {
        say_slot_range();
    } else {
        print_usage();
    }
    return 2;
}

int run_command(Context &c, const std::string &cmd, const std::vector<std::string> &args) {
    const CommandSpec *spec = find_command(cmd);
    if (!spec) {
        return 2;
    }
    if (spec->first_arg != FirstArg::None && !first_arg_fits(spec->first_arg, args[0])) {
        if (spec->first_arg == FirstArg::Slot) {
            say_slot_range();
        }
        return 2;
    }
    try {
        return spec->run(c, args);
    } catch (const InterruptedError &) {
        std::fprintf(stderr, "%s: interrupted\n", cmd.c_str());
        return 130;
    } catch (const std::exception &e) {
        std::fprintf(stderr, "%s: %s\n", cmd.c_str(), e.what());
        return 1;
    }
}

}  // namespace tsigner
