/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <string>

#include "tectrosigner/bytes.h"

namespace tectrosigner {

/**
 * The device key file (`device.pub`). It holds the ML-KEM-1024 public key of a device, identifies the device, and a session is set up with it. It must be kept private.
 *
 * Thread safety: immutable after creation, so safe to read from several threads.
 */
class PublicKeyFile {
public:
    /**
   * Reads a PEM file that holds an ML-KEM-1024 public key.
   *
   * @param path  the file
   * @return the key
   * @throws IoError when the file cannot be read
   * @throws Error(KeyFile) when it does not hold an ML-KEM-1024 key
   */
    static PublicKeyFile load(const std::string &path);

    /**
   * Makes the key from the text of a PEM file that the caller has read already. Use it when the caller must check the
   * file and read it through one open handle.
   *
   * @param pem   the text of the file
   * @param name  how the file is named in the error messages
   * @throws Error(KeyFile) when it does not hold an ML-KEM-1024 key
   */
    static PublicKeyFile from_pem(const std::string &pem, const std::string &name);

    /**
   * Makes the key from its 1568 raw bytes.
   *
   * @throws Error(KeyFile) when the size is different
   */
    static PublicKeyFile from_raw(ByteView raw);

    /** The 1568 raw bytes of the key. */
    const Bytes &raw() const { return raw_; }

    /** The serial of the device: the first 16 hex digits, in lower case, of the SHA-256 of the raw key. */
    const std::string &serial() const { return serial_; }

private:
    PublicKeyFile() = default;

    Bytes raw_;
    std::string serial_;
};

}  // namespace tectrosigner
