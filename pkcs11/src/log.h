/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <string>

namespace tectrosigner {
namespace pkcs11 {

/* An optional log file (the "log" line of the configuration). It never holds a PIN, a secret or a key.
 * Without a path nothing is written. All functions are safe to call from several threads and never throw. */
void log_set_path(const std::string &path);
void log_line(const std::string &text);

}  // namespace pkcs11
}  // namespace tectrosigner
