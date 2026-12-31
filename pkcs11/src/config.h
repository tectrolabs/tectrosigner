/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <map>
#include <string>
#include <vector>

#include "tectrosigner/public_key_file.h"

namespace tectrosigner {
namespace pkcs11 {

/* What the module reads from its configuration file and its environment (see the documentation of the module).
 * It holds paths and ports only, never a PIN or a key. */
struct Config {
    std::vector<std::string> key_paths;       /* files and folders with device public key files */
    std::map<std::string, std::string> ports; /* serial (lower case) -> port, for systems without a lookup */
    std::string log_path;
    std::vector<PublicKeyFile> keys;   /* keys that are already loaded (used by tests) */
    std::vector<std::string> problems; /* what was wrong in the text, for the log */

    /* The text of a configuration file. Lines are "key = value", "port <serial> = <port>", comments start with #. */
    static Config parse(const std::string &text);

    /* The configuration file (the one that the environment variable names, or the first that exists in the usual places)
   * and then the variable for key files (folders and files, separated by ':' or by ';' on Windows). The names are in
   * branding.h. */
    static Config load_default();

    /* For tests: 0 makes the module ignore its environment as in a setuid program, 1 trusts it, -1 asks the system. */
    static void set_environment_trusted_for_test(int trusted);

    /* Reads every public key file. A folder gives every *.pub in it. A file that cannot be used is skipped and named in
   * problems. Two files with the same serial give the first one. The keys of "keys" come first. */
    std::vector<PublicKeyFile> load_keys(std::vector<std::string> &problems_out) const;
};

}  // namespace pkcs11
}  // namespace tectrosigner
