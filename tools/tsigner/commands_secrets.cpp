/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* The commands for secrets: init, login, logout, passwd, unblock and factory-reset. */

#include <cstdio>
#include <cstring>

#include "commands_impl.h"
#include "terminal.h"
#include "tectrosigner/status.h"

namespace tsigner {

using namespace tectrosigner;

int cmd_login(Context &c, const Args &a) {
    const Role role = a[0] == "user" ? Role::User : a[0] == "admin" ? Role::Admin : Role::Reset;
    int tries = 0;
    int64_t ms = 0;
    const int st = session_login(c, role, &tries, &ms);
    if (st < 0) {
        return 1;
    }
    if (st == 0) {
        c.con.say(
                "%s accepted (%s, %lld ms). The login lasts until this program ends, because the session ends with it.\n",
                role_name(role), tries_left_text(tries).c_str(), static_cast<long long>(ms));
        return 0;
    }
    if (st == 31) {
        c.con.say("wrong %s: %s (%lld ms)\n", role_name(role), tries_left_text(tries).c_str(),
                  static_cast<long long>(ms));
    } else if (st == 32) {
        c.con.say("the %s is BLOCKED\n", role_name(role));
    } else {
        c.con.say("login refused: status %d (%s)\n", st, status_text(st));
    }
    return 1;
}

int cmd_logout(Context &c, const Args &) {
    const int st = call_status("logout", [&] { c.dev.logout(); });
    if (st < 0) {
        return 1;
    }
    c.con.say("logout: status %d (%s)\n", st, status_text(st));
    return st != 0;
}

/* Sets all three secrets: user PIN, admin PIN and reset code, 8 to 64 bytes each and all different */
int cmd_init(Context &c, const Args &) {
    static const char *const names[3] = {"user PIN", "admin PIN", "reset code"};
    std::vector<Secret> v;
    if (c.opt.have_pinfile) {
        if (!file_secrets(c.opt.pinfile, 3, 3, v)) {
            return 1;
        }
    } else {
        for (int i = 0; i < 3; i++) {
            Secret a, again;
            if (!prompt_secret((std::string("Enter the new ") + names[i] + ": ").c_str(), a)) {
                return 1;
            }
            if (!prompt_secret((std::string("Enter the ") + names[i] + " again: ").c_str(), again) ||
                !same_secret(a, again)) {
                std::fprintf(stderr, "the two entries of the %s differ\n", names[i]);
                return 1;
            }
            v.push_back(std::move(a));
        }
    }
    for (int i = 0; i < 3; i++) {
        for (int j = i + 1; j < 3; j++) {
            if (same_secret(v[i], v[j])) {
                std::fprintf(stderr, "the %s and the %s must differ\n", names[i], names[j]);
                return 1;
            }
        }
    }
    const int st = call_status("init", [&] { c.dev.initialize(v[0], v[1], v[2]); });
    if (st < 0) {
        return 1;
    }
    if (st == 0) {
        c.con.say(
                "init done: the three secrets are set and the device is Ready. Log in with: login user|admin|reset\n");
        return 0;
    }
    c.con.say("init refused: status %d (%s)\n", st, status_text(st));
    return 1;
}

int cmd_passwd(Context &c, const Args &) {
    Secret oldpin, newpin;
    if (!two_secrets(c, "current user PIN", "new user PIN", oldpin, newpin)) {
        return 1;
    }
    if (same_secret(oldpin, newpin)) {
        std::fprintf(stderr, "the new user PIN is the same as the old one, nothing is changed\n");
        return 1;
    }
    const int64_t t0 = now_ms();
    LoginResult r;
    const int st = call_status("passwd", [&] { r = c.dev.change_pin(oldpin, newpin); });
    if (st < 0) {
        return 1;
    }
    if (r.status == 0) {
        c.con.say("the user PIN is changed (%lld ms)\n", static_cast<long long>(now_ms() - t0));
        return 0;
    }
    if (r.status == 31) {
        c.con.say("wrong current user PIN: %s\n", tries_left_text(r.tries_left).c_str());
    } else if (r.status == 32) {
        c.con.say("the user PIN is BLOCKED. The admin PIN sets a new one: unblock user\n");
    } else {
        c.con.say("passwd refused: status %u (%s)\n", r.status, status_text(r.status));
    }
    return 1;
}

/* unblock user: the admin PIN logs in and a new user PIN is set. unblock admin: the reset code logs in and the counter

 * of the admin PIN is reset. */
int cmd_unblock(Context &c, const Args &a) {
    const bool user = a[0] == "user";
    int tries = 0;
    int st;
    if (user) {
        Secret newpin;
        if (c.opt.have_pinfile) {
            std::vector<Secret> v;
            if (!file_secrets(c.opt.pinfile, 2, 2, v)) {
                return 1;
            }
            newpin = std::move(v[1]);
        } else {
            Secret again;
            if (!prompt_secret("Enter the new user PIN: ", newpin) ||
                !prompt_secret("Enter the new user PIN again: ", again) || !same_secret(newpin, again)) {
                std::fprintf(stderr, "no new user PIN\n");
                return 1;
            }
        }
        st = session_login(c, Role::Admin, &tries, nullptr);
        if (st != 0) {
            if (st == 31) {
                std::fprintf(stderr, "wrong admin PIN, %s\n", tries_left_text(tries).c_str());
            } else if (st == 32) {
                std::fprintf(stderr,
                             "the admin PIN is BLOCKED (the reset code can reset its counter: unblock admin)\n");
            } else if (st > 0) {
                std::fprintf(stderr, "login refused: status %d (%s)\n", st, status_text(st));
            }
            return 1;
        }
        st = call_status("unblock", [&] { c.dev.unblock_user_pin(newpin); });
    } else {
        st = session_login(c, Role::Reset, &tries, nullptr);
        if (st != 0) {
            if (st == 31) {
                std::fprintf(stderr, "wrong reset code, %s\n", tries_left_text(tries).c_str());
            } else if (st == 32) {
                std::fprintf(stderr, "the reset code is BLOCKED, the admin PIN can no longer be unblocked\n");
            } else if (st > 0) {
                std::fprintf(stderr, "login refused: status %d (%s)\n", st, status_text(st));
            }
            return 1;
        }
        st = call_status("unblock", [&] { c.dev.unblock_admin_pin(); });
    }
    if (st < 0) {
        return 1;
    }
    if (st == 0) {
        if (user) {
            c.con.say("a new user PIN is set\n");
        } else {
            c.con.say("the counter of the admin PIN is reset, the admin PIN is the same\n");
        }
        return 0;
    }
    c.con.say("unblock refused: status %d (%s)\n", st, status_text(st));
    return 1;
}

/* Erases every key and every secret and returns the device to Uninitialized. */
int cmd_factory_reset(Context &c, const Args &) {
    DeviceInfo i;
    try {
        i = c.dev.info();
    } catch (const std::exception &e) {
        explain("info", e);
        return 1;
    }
    if (i.state == DeviceState::Uninitialized) {
        c.con.say("the device is Uninitialized, there is nothing to erase\n");
        return 0;
    }
    if (i.state != DeviceState::Ready && i.state != DeviceState::Tampered) {
        std::fprintf(stderr, "the device is in state %u, which the factory reset does not accept\n",
                     static_cast<unsigned>(i.state));
        return 1;
    }
    if (!c.opt.yes &&
        !confirm_on_terminal("This ERASES EVERY KEY AND SECRET on the device for good. Type WIPE to confirm: ", "WIPE",
                             "no terminal to ask on, use -y")) {
        std::fprintf(stderr, "not erased\n");
        return 1;
    }
    if (i.state == DeviceState::Ready) {
        int tries = 0;
        const int lr = session_login(c, Role::Reset, &tries, nullptr);
        if (lr == 32) {
            c.con.say(
                    "the reset code is blocked. The reset works only if all three secrets are blocked, trying that.\n");
        } else if (lr == 31) {
            std::fprintf(stderr, "wrong reset code, %s\n", tries_left_text(tries).c_str());
            return 1;
        } else if (lr != 0) {
            if (lr > 0) {
                std::fprintf(stderr, "login refused: status %d (%s)\n", lr, status_text(lr));
            }
            return 1;
        }
    } else {
        c.con.say("the device is Tampered: the reset needs no login and deletes every slot first.\n");
    }
    const int st = call_status("factory-reset", [&] { c.dev.factory_reset(); });
    if (st < 0) {
        return 1;
    }
    if (st == 0) {
        c.con.say(
                "factory-reset done: every key and secret is erased and the device is Uninitialized. Set it up again with: init\n");
        return 0;
    }
    c.con.say("factory-reset refused: status %d (%s)\n", st, status_text(st));
    return 1;
}

}  // namespace tsigner
