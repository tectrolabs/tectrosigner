/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <stdexcept>
#include <string>

namespace tectrosigner {

/**
 * Why a session or a command failed. A device status other than 0 in a normal reply is not an error of the session:
 * the caller reads it from CommandReply. The commands of Device throw it as DeviceStatus.
 */
enum class ErrorKind {
    NoAnswer,     /* the device sent nothing, which it also does for a frame it cannot open */
    Truncated,    /* the answer stopped in the middle */
    BadFrame,     /* the answer does not open, or has a wrong shape */
    DeviceStatus, /* the device answered with a status other than success, see Error::status() */
    KeyFile,      /* the device key file cannot be used */
    BadSignature, /* the signature of the device does not verify against the signing public key of the slot */
    UnknownModel  /* the firmware major version is not known to this library: a newer model, see product.h */
};

/**
 * The error of a session or a command. what() is a text for a person and kind() tells a program what happened.
 *
 * Thread safety: an exception object is not shared between threads.
 */
class Error : public std::runtime_error {
public:
    Error(ErrorKind kind, const std::string &message, int status = -1)
        : std::runtime_error(message), kind_(kind), status_(status) {}

    /** What kind of failure this is. */
    ErrorKind kind() const { return kind_; }

    /** The status byte of the device for ErrorKind::DeviceStatus, otherwise -1. */
    int status() const { return status_; }

private:
    ErrorKind kind_;
    int status_;
};

/**
 * Thrown by Device::sign when the signature of the device does not verify against the signing public key of the slot.
 * No signature is returned. Its kind() is ErrorKind::BadSignature.
 */
class BadSignatureError : public Error {
public:
    explicit BadSignatureError(const std::string &message) : Error(ErrorKind::BadSignature, message) {}
};

/** A failure inside OpenSSL. The library throws it from any function that does cryptography. */
class CryptoError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/** The text of a status byte of the device. The pointer is valid for the life of the program. */
const char *status_text(int status);

}  // namespace tectrosigner
