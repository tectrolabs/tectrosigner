/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <memory>

#include "config.h"
#include "provider.h"

namespace tectrosigner {
namespace pkcs11 {
namespace testing {

/* For the tests, which link the core of the module and not the shared library: the next C_Initialize uses this provider
 * and this configuration instead of the system. These functions are not part of the shared library. */
void install(std::unique_ptr<DeviceProvider> provider, Config config);
void clear();

}  // namespace testing
}  // namespace pkcs11
}  // namespace tectrosigner
