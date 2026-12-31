/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <memory>

#include "core/frame.h"
#include "tectrosigner/device.h"
#include "tectrosigner/public_key_file.h"
#include "tectrosigner/transport.h"

namespace tectrosigner {

/** The largest command that a session sends (the command number, the length and the data), in bytes. */
constexpr size_t kMaxCommandPlaintext = 1024;

/**
 * An encrypted session with a device. It is opened with the public key of the device, and every frame that follows is
 * encrypted and authenticated and has a counter. The transport must outlive the session.
 *
 * Most programs use Device, which adds the commands, the lock and the repeats. A Session is the lower layer.
 *
 * Thread safety: not safe for concurrent use. Device adds the lock.
 */
class Session {
public:
    /**
   * Runs the handshake. The caller should have dropped stale input first (Transport::discard_input).
   *
   * @param transport  the connection to the device
   * @param key        the public key file of the device
   * @param options    the time limits
   * @return the open session
   * @throws Error(NoAnswer) or Error(Truncated) when the device does not answer in time
   * @throws Error(DeviceStatus) when the device refuses, for example for an unsupported protocol version
   * @throws IoError when the port fails
   */
    static std::unique_ptr<Session> open(Transport &transport, const PublicKeyFile &key, SessionOptions options = {});

    /**
   * Sends one command and returns its reply. A status other than 0 in the reply is returned, not thrown.
   *
   * @param cmd         the command number
   * @param data        the command data
   * @param timeout_ms  the wait for the first byte of the reply, 0 for SessionOptions::reply_timeout_ms
   * @throws Error(NoAnswer) when the device sends nothing, which it also does for a frame it cannot open (so for a
   *         device that does not hold the key of this public key file)
   * @throws Error(Truncated) or Error(BadFrame) when the reply is damaged, or when the device answers a plain status
   *         byte instead of a frame (it does that only for a frame that it did not use)
   * @throws std::logic_error for a command after any of these errors: the session is over, open a new one
   * @throws IoError when the port fails
   * @throws std::invalid_argument when the data is too long
   */
    CommandReply command(uint16_t cmd, ByteView data = ByteView(), int timeout_ms = 0);

private:
    friend struct SessionInternals; /* the parts below it, for Device and for tests of the protocol (not installed) */

    void send_command(uint16_t cmd, ByteView data = ByteView());
    void send_plaintext(ByteView plaintext);
    CommandReply receive_reply(int timeout_ms = 0);
    CommandReply read_reply(int timeout_ms);

    Session(Transport &t, SessionOptions o, ByteView k_h2d, ByteView k_d2h)
        : transport_(&t), options_(o), h2d_(k_h2d), d2h_(k_d2h) {}

    Transport *transport_;
    SessionOptions options_;
    FrameCodec h2d_, d2h_;
    uint64_t c_h2d_ = 0, c_d2h_ = 0;
    bool awaiting_ = false;
    bool broken_ = false; /* a frame went out and no valid reply came back: never seal again in this session */
};

}  // namespace tectrosigner
