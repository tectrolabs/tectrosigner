/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* The commands for keys and signing: keygen, list, pubkey, label, delete and sign, and tsigner verify. */

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include "commands_impl.h"
#include "core/text_escape.h"
#include "crypto/crypto.h"
#include "tectrosigner/status.h"
#include "tectrosigner/verify.h"

namespace tsigner {

using namespace tectrosigner;

namespace {

/* The label of a key is at most 32 bytes. */
bool label_fits(const std::string &label) {
    if (label.size() <= kLabelBytes) {
        return true;
    }
    std::fprintf(stderr, "a label is at most %d bytes\n", static_cast<int>(kLabelBytes));
    return false;
}

/* With -o, writes the signing public key to the file. */
int save_public_key(Context &c, const Bytes &pk) {
    if (!c.opt.have_out) {
        return 0;
    }
    if (!write_file(c.opt.out, pk)) {
        return 1;
    }
    c.con.say("signing public key (%d bytes) written to %s\n", static_cast<int>(pk.size()), c.opt.out.c_str());
    return 0;
}

int keygen_once(Context &c, int slot, const std::string &label) {
    if (!label_fits(label)) {
        return 1;
    }
    if (c.opt.have_out && !check_output_path(c.opt.out)) {
        return 1; /* before the PIN is asked, so a key is not made for a file that cannot be written */
    }
    if (need_login(c, true) != 0) {
        return 1;
    }
    Bytes pk;
    const int st = call_status(
            "keygen", [&] { pk = c.dev.generate_key(slot, label, static_cast<uint64_t>(std::time(nullptr))); });
    if (st != 0) {
        return slot_fail("keygen", st);
    }
    c.con.say("slot %d: ML-DSA-87 key made, locked. Signing public key SHA-256 %s\n", slot, sha256_hex(pk).c_str());
    return save_public_key(c, pk);
}

}  // namespace

int cmd_keygen(Context &c, const Args &a) {
    const int slot = parse_slot(a[0]);
    return keygen_once(c, slot, a[1]);
}

int cmd_list(Context &c, const Args &) {
    if (need_login(c, false) != 0) {
        return 1;
    }
    std::vector<SlotInfo> l;
    const int st = call_status("list", [&] { l = c.dev.list_slots(); });
    if (st != 0) {
        return slot_fail("list", st);
    }
    c.con.say("slot  state    flags   algorithm  created (UTC)         label\n");
    for (const SlotInfo &s : l) {
        if (s.state == SlotState::Empty) {
            continue;
        }
        if (s.state == SlotState::Damaged) {
            c.con.say("%4d  DAMAGED  (delete it with: delete %d)\n", s.slot, s.slot);
            continue;
        }
        char when[32] = "-";
        if (s.created_unix_seconds != 0 && s.created_unix_seconds < 32503680000ULL) {
            time_t tt = static_cast<time_t>(s.created_unix_seconds);
            std::strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S", std::gmtime(&tt));
        } else if (s.created_unix_seconds != 0) {
            std::snprintf(when, sizeof when, "0x%llx", static_cast<unsigned long long>(s.created_unix_seconds));
        }
        c.con.say("%4d  active   %-7s %-10s %-21s %s\n", s.slot, s.locked ? "locked" : "-",
                  s.algorithm == SlotAlgorithm::MlDsa87 ? "ML-DSA-87" : "unknown", when,
                  escape_control(s.label).c_str());
    }
    return 0;
}

int cmd_pubkey(Context &c, const Args &a) {
    const int slot = parse_slot(a[0]);
    if (c.opt.have_out && !check_output_path(c.opt.out)) {
        return 1;
    }
    if (need_login(c, false) != 0) {
        return 1;
    }
    Bytes pk;
    const int st = call_status("pubkey", [&] { pk = c.dev.public_key(slot); });
    if (st != 0) {
        return slot_fail("pubkey", st);
    }
    c.con.say("slot %d: signing public key SHA-256 %s\n", slot, sha256_hex(pk).c_str());
    return save_public_key(c, pk);
}

int cmd_label(Context &c, const Args &a) {
    const int slot = parse_slot(a[0]);
    const std::string &label = a[1];
    if (!label_fits(label)) {
        return 1;
    }
    if (need_login(c, true) != 0) {
        return 1;
    }
    const int st = call_status("label", [&] { c.dev.set_slot_label(slot, label); });
    if (st != 0) {
        return slot_fail("label", st);
    }
    c.con.say("slot %d: label changed\n", slot);
    return 0;
}

int cmd_delete(Context &c, const Args &a) {
    const int slot = parse_slot(a[0]);
    if (!confirm_delete(c, "This erases the key in the slot for good.", slot)) {
        std::fprintf(stderr, "not deleted\n");
        return 1;
    }
    if (need_login(c, true) != 0) {
        return 1;
    }
    int st = call_status("delete", [&] { c.dev.delete_slot(slot); });
    if (st == 37) { /* locked: unlock the slot and try again */
        st = call_status("delete", [&] { c.dev.unlock_slot(slot); });
        if (st != 0) {
            return slot_fail("delete", st);
        }
        st = call_status("delete", [&] { c.dev.delete_slot(slot); });
    }
    if (st != 0) {
        return slot_fail("delete", st);
    }
    c.con.say("slot %d deleted (a slot that was empty or damaged is clean now)\n", slot);
    return 0;
}

int cmd_sign(Context &c, const Args &a) {
    const int slot = parse_slot(a[0]);
    const std::string &msgpath = a[1];
    Bytes msg;
    if (!read_file(msgpath, msg)) {
        return 1;
    }
    if (c.opt.have_out && !check_output_path(c.opt.out)) {
        return 1; /* before the PIN is asked and before the device signs */
    }
    /* signing is the user role only, -A does not apply */
    int tries = 0;
    const int lst = session_login(c, Role::User, &tries, nullptr);
    if (lst != 0) {
        if (lst == 31) {
            std::fprintf(stderr, "wrong user PIN, %s\n", tries_left_text(tries).c_str());
        } else if (lst == 32) {
            std::fprintf(stderr, "the user PIN is BLOCKED (the admin PIN can set a new one: unblock user)\n");
        } else if (lst > 0) {
            std::fprintf(stderr, "login refused: status %d (%s)\n", lst, status_text(lst));
        }
        return 1;
    }
    Bytes pk, sig;
    /* every message of this command starts with "sign:", also the one about the public key that is read first */
    int st = call_status("sign", [&] { pk = c.dev.public_key(slot); });
    if (st != 0) {
        return slot_fail("sign", st);
    }
    const auto mu = compute_mu(pk, msg);
    const int64_t t0 = now_ms();
    st = call_status("sign", [&] { sig = c.dev.sign_mu(slot, mu); });
    const int64_t ms = now_ms() - t0;
    if (st != 0) {
        return slot_fail("sign", st);
    }
    if (!verify(pk, msg, sig)) {
        std::fprintf(stderr,
                     "sign: FAIL the signature of the device does NOT verify with OpenSSL. It is not written.\n");
        return 1;
    }
    c.con.say(
            "slot %d: signature made in %lld ms and verified with OpenSSL ML-DSA-87 against the signing public key of the slot (SHA-256 %s)\n",
            slot, static_cast<long long>(ms), sha256_hex(pk).c_str());
    c.con.say(
            "Compare it with the signing public key you saved when the key was made: the device and this check both use the key that the device reports.\n");
    if (c.opt.have_out) {
        if (!write_file(c.opt.out, sig)) {
            return 1;
        }
        c.con.say("signature (%d bytes) written to %s\n", static_cast<int>(sig.size()), c.opt.out.c_str());
    }
    return 0;
}

int verify_command(Console &con, const std::string &pkpath, const std::string &msgpath, const std::string &sigpath) {
    Bytes pk, msg, sig;
    if (!read_file(pkpath, pk)) {
        return 1;
    }
    if (pk.size() != crypto::kMlDsa87PublicKeyBytes) {
        std::fprintf(stderr, "%s is %llu bytes, a signing public key is %d\n", pkpath.c_str(),
                     static_cast<unsigned long long>(pk.size()), static_cast<int>(crypto::kMlDsa87PublicKeyBytes));
        return 1;
    }
    if (!read_file(msgpath, msg) || !read_file(sigpath, sig)) {
        return 1;
    }
    if (sig.size() != crypto::kMlDsa87SignatureBytes) {
        con.say("NOT VALID: a signature is %d bytes, %s is %llu\n", static_cast<int>(crypto::kMlDsa87SignatureBytes),
                sigpath.c_str(), static_cast<unsigned long long>(sig.size()));
        return 1;
    }
    if (!verify(pk, msg, sig)) {
        con.say("NOT VALID: the signature does not verify for this message and signing public key\n");
        return 1;
    }
    con.say("VALID: ML-DSA-87 signature verified with OpenSSL\n");
    return 0;
}

}  // namespace tsigner
