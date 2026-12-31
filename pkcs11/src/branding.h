/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

/* Every name that a user of the PKCS#11 module can see, in one place. If the name of the product changes, this file
 * (and the output name of the module in CMakeLists.txt) is what changes. The tests use these constants too. */

#include <string>

namespace tectrosigner {
namespace pkcs11 {
namespace branding {

/* what the module says about itself to an application */
constexpr const char *kManufacturer = "TectroLabs L.L.C.";
constexpr const char *kProduct = "TectroSigner PQ"; /* the model of the token, the start of its label */

inline std::string token_label(const std::string &serial) {
    return std::string(kProduct) + " " + serial;
}

inline std::string slot_description(const std::string &serial) {
    return std::string(kProduct) + " USB device " + serial;
}

inline std::string library_description() {
    return std::string(kProduct) + " PKCS#11 module";
}

/* the environment variables */
constexpr const char *kEnvConfigFile = "TECTROSIGNER_PKCS11_CONF"; /* the configuration file */
constexpr const char *kEnvKeys = "TECTROSIGNER_KEYS";              /* folders and files with device.pub files */

/* where the configuration file is looked for */
constexpr const char *kConfigFolderUnix = "tectrosigner"; /* ~/.config/<this>/pkcs11.conf and /etc/<this>/pkcs11.conf */
constexpr const char *kConfigFolderSystem =
        "TectroSigner"; /* %APPDATA%\<this>\pkcs11.conf and ~/Library/Application Support/<this> */
constexpr const char *kConfigFileName = "pkcs11.conf";

}  // namespace branding
}  // namespace pkcs11
}  // namespace tectrosigner
