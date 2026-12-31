/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

/* The parts of a Session below command(): the two halves of a command, the codecs and the counters. Device uses the
 * halves, and tests of the protocol use all of them. This header is not installed. */

#include "core/session.h"

namespace tectrosigner {

struct SessionInternals {
    /** Sends a command and does not wait for the reply. */
    static void send_command(Session &s, uint16_t cmd, ByteView data = ByteView()) { s.send_command(cmd, data); }

    /** Sends any plaintext (at most kMaxFramePlaintext bytes) as the next frame, to test how the device treats it. */
    static void send_plaintext(Session &s, ByteView plaintext) { s.send_plaintext(plaintext); }

    /** Reads the reply to the command that was sent. Throws as Session::command() does. */
    static CommandReply receive_reply(Session &s, int timeout_ms = 0) { return s.receive_reply(timeout_ms); }

    /** The transport of the session. */
    static Transport &transport(Session &s) { return *s.transport_; }

    /** The codec of the host to device direction. */
    static const FrameCodec &host_codec(const Session &s) { return s.h2d_; }

    /** The codec of the device to host direction. */
    static const FrameCodec &device_codec(const Session &s) { return s.d2h_; }

    /** The number of the next frame that the host sends. */
    static uint64_t host_counter(const Session &s) { return s.c_h2d_; }

    /** The number of the next frame that the device sends. */
    static uint64_t device_counter(const Session &s) { return s.c_d2h_; }
};

}  // namespace tectrosigner
