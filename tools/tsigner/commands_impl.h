/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

/* What the command files share: the helpers, and the command functions that the table in commands.cpp calls. */

#include <cstdint>
#include <cstdio>
#include <exception>
#include <string>
#include <vector>

#include "commands.h"
#include "tectrosigner/status.h"

namespace tsigner {

using Args = std::vector<std::string>;

/* ---- helpers (commands_support.cpp) ---- */

int64_t now_ms();
std::string hex(const uint8_t *p, size_t n);
std::string sha256_hex(const tectrosigner::Bytes &b);

/* Prints why a call got no usable reply. */
void explain(const char *what, const std::exception &e);

/* Runs a call. Returns 0 when it worked, the status byte of the device when it answered one, and -1 when it failed some
 * other way (the reason is printed). */
template <typename F>
int call_status(const char *what, F f) {
    try {
        f();
        return 0;
    } catch (const tectrosigner::Error &e) {
        if (e.kind() == tectrosigner::ErrorKind::DeviceStatus && e.status() > 0) {
            /* the library adds a note to some statuses (for example that a new session was opened), show it */
            if (std::string(e.what()) != tectrosigner::status_text(e.status())) {
                std::fprintf(stderr, "%s: %s\n", what, e.what());
            }
            return e.status();
        }
        explain(what, e);
        return -1;
    } catch (const std::exception &e) {
        explain(what, e);
        return -1;
    }
}

/* "1 try left" or "9 tries left". */
std::string tries_left_text(int tries);

/* Prints the status of the device for a failed slot command and returns 1. */
int slot_fail(const char *what, int st);

const char *role_name(tectrosigner::Role r);

/* The number of a slot, or -1 when the text is not a slot. */
int parse_slot(const std::string &a);

bool read_file(const std::string &path, tectrosigner::Bytes &out);
bool write_file(const std::string &path, const tectrosigner::Bytes &b);

/* Looks at the output path of -o before the PIN is asked and the device is used: a link, a folder, a read-only file or
 * a folder that cannot be written are refused with the same text as write_file. Prints why and returns false. The
 * checks of write_file stay, because the file can change in between. */
bool check_output_path(const std::string &path);

/* One secret for a login, from the terminal or from the -f file. */
bool one_secret(Context &c, tectrosigner::Role role, tectrosigner::Secret &out);

/* Logs in with one role. Returns the status byte of the device (0 accepted) or -1 when there was no answer. */
int session_login(Context &c, tectrosigner::Role role, int *tries, int64_t *ms);

/* Logs in for a command: the admin for everything that changes a slot, the user (or the admin with -A) for listing. */
int need_login(Context &c, bool admin);

bool two_secrets(Context &c, const char *name1, const char *name2, tectrosigner::Secret &a, tectrosigner::Secret &b);
bool same_secret(const tectrosigner::Secret &a, const tectrosigner::Secret &b);

/* Asks to type the slot number. Without a terminal the answer has to come from -y. */
bool confirm_delete(Context &c, const char *what, int slot);

/* ---- the commands, each takes the words after its name ---- */

int cmd_info(Context &c, const Args &a);
int cmd_health(Context &c, const Args &a);
int cmd_entropy(Context &c, const Args &a);
int cmd_noise(Context &c, const Args &a);
int cmd_noise1(Context &c, const Args &a);
int cmd_noise2(Context &c, const Args &a);
int cmd_stream(Context &c, const Args &a);
int cmd_init(Context &c, const Args &a);
int cmd_login(Context &c, const Args &a);
int cmd_logout(Context &c, const Args &a);
int cmd_list(Context &c, const Args &a);
int cmd_pubkey(Context &c, const Args &a);
int cmd_keygen(Context &c, const Args &a);
int cmd_label(Context &c, const Args &a);
int cmd_delete(Context &c, const Args &a);
int cmd_sign(Context &c, const Args &a);
int cmd_passwd(Context &c, const Args &a);
int cmd_unblock(Context &c, const Args &a);
int cmd_factory_reset(Context &c, const Args &a);

}  // namespace tsigner
