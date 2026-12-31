/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include "core/session.h"

#include <array>
#include <stdexcept>

#include "crypto/crypto.h"
#include "tectrosigner/status.h"

namespace tectrosigner {
namespace {

constexpr size_t kNonceBytes = 32;
constexpr size_t kSessionKeyBytes = crypto::kAes256KeyBytes;
constexpr size_t kKeyMaterialBytes = 2 * kSessionKeyBytes; /* the key of each direction */
const char *const kSessionLabel = "TectroSign v1";

/* Wipes a buffer on every way out of a scope, a thrown exception included. */
struct WipeBytes {
    Bytes &b;

    ~WipeBytes() { crypto::cleanse(b); }
};

/* The same for a fixed size array. */
template <size_t N>
struct WipeArray {
    std::array<uint8_t, N> &a;

    ~WipeArray() { crypto::cleanse(a.data(), a.size()); }
};

}  // namespace

std::unique_ptr<Session> Session::open(Transport &t, const PublicKeyFile &key, SessionOptions opt) {
    crypto::KemResult kem = crypto::mlkem1024_encapsulate(key.raw());
    WipeArray<crypto::kMlKem1024SharedSecretBytes> wipe_kem{
            kem.secret}; /* the shared secret is wiped when this function ends, however it ends */
    Secret secret{ByteView(kem.secret)};
    crypto::cleanse(kem.secret.data(), kem.secret.size());

    Bytes hello = {kTypeHello, kProtocolVersion};
    hello.insert(hello.end(), kem.ciphertext.begin(), kem.ciphertext.end());
    t.write(hello);

    uint8_t status = 0;
    if (t.read(&status, 1, opt.hello_timeout_ms) != 1) {
        throw Error(ErrorKind::NoAnswer, "no answer when the session was opened");
    }
    if (status != 0) {
        throw Error(ErrorKind::DeviceStatus, std::string("the device refused the session: ") + status_text(status),
                    status);
    }
    uint8_t nonce[kNonceBytes];
    if (t.read(nonce, kNonceBytes, opt.frame_gap_ms) != kNonceBytes) {
        throw Error(ErrorKind::Truncated, "the reply that opens the session is too short");
    }

    /* Derives the two session keys from the shared secret, ciphertext, device nonce, serial and protocol label */
    Secret okm(0);
    {
        Bytes out = crypto::shake256({secret, kem.ciphertext, ByteView(nonce, kNonceBytes),
                                      ByteView::text(key.serial().c_str()), ByteView::text(kSessionLabel)},
                                     kKeyMaterialBytes);
        WipeBytes wipe_out{out};
        okm = Secret{ByteView(out)};
    }
    return std::unique_ptr<Session>(new Session(t, opt, ByteView(okm.data(), kSessionKeyBytes),
                                                ByteView(okm.data() + kSessionKeyBytes, kSessionKeyBytes)));
}

void Session::send_plaintext(ByteView plain) {
    if (broken_) {
        /* the frame that was sent last got no valid reply, so the device may or may not have used its counter */
        throw std::logic_error("the session ended after a reply failed, open a new session");
    }
    Bytes frame = h2d_.seal(c_h2d_, plain);
    /* From here on the counter counts as used: a write that throws may have delivered the frame, and the same counter
     * must never seal a second message. A failed write ends the session like a failed reply does. */
    awaiting_ = true;
    try {
        transport_->write(frame);
    } catch (...) {
        broken_ = true;
        throw;
    }
}

void Session::send_command(uint16_t cmd, ByteView data) {
    if (4 + data.size() > kMaxCommandPlaintext) {
        throw std::invalid_argument("command data is too long");
    }
    Bytes plain = {static_cast<uint8_t>(cmd), static_cast<uint8_t>(cmd >> 8), static_cast<uint8_t>(data.size()),
                   static_cast<uint8_t>(data.size() >> 8)};
    WipeBytes wipe_plain{plain}; /* the data can be a PIN, and send_plaintext can throw */
    plain.insert(plain.end(), data.data(), data.data() + data.size());
    send_plaintext(plain);
}

CommandReply Session::receive_reply(int timeout_ms) {
    try {
        return read_reply(timeout_ms);
    } catch (...) {
        /* A frame went out and no valid reply came back. The device may have used the frame, so the counter of this
         * direction must never seal another message: the session is over. */
        broken_ = awaiting_;
        throw;
    }
}

CommandReply Session::read_reply(int timeout_ms) {
    const int first = timeout_ms > 0 ? timeout_ms : options_.reply_timeout_ms;
    Bytes frame(kFrameHeaderBytes);
    if (transport_->read(frame.data(), 1, first) != 1) {
        throw Error(
                ErrorKind::NoAnswer,
                "no answer. The device sends nothing to a frame it cannot open, so it probably does not hold the key of this "
                "device key file (or its serial differs)");
    }
    if (frame[0] != kTypeFrame) {
        /* In an open session the device sends a plain status only for a frame that it did not use. It is a fault of the
         * connection like a missing reply, and not the answer to the command, so it is not a status of the command. */
        throw Error(ErrorKind::BadFrame, std::string("the device answered with a plain status instead of a reply: ") +
                                                 status_text(frame[0]));
    }
    if (transport_->read(frame.data() + 1, 2, options_.frame_gap_ms) != 2) {
        throw Error(ErrorKind::Truncated, "the reply stopped in the header");
    }
    const size_t len = static_cast<size_t>(frame[1]) | (static_cast<size_t>(frame[2]) << 8);
    if (len < 1 || len > kMaxFramePlaintext) {
        throw Error(ErrorKind::BadFrame, "the reply has an impossible length");
    }
    frame.resize(kFrameHeaderBytes + len + kFrameTagBytes);
    if (transport_->read(frame.data() + kFrameHeaderBytes, len + kFrameTagBytes, options_.frame_gap_ms) !=
        len + kFrameTagBytes) {
        throw Error(ErrorKind::Truncated, "the reply stopped in the middle");
    }
    Bytes plain;
    WipeBytes wipe_plain{plain};
    if (!d2h_.open(c_d2h_, frame, plain)) {
        throw Error(ErrorKind::BadFrame, "the reply does not open (wrong key or a damaged reply)");
    }
    c_d2h_++;
    if (awaiting_) {
        c_h2d_++;
        awaiting_ = false;
    }
    CommandReply r;
    r.status = plain[0];
    r.data.assign(plain.begin() + 1, plain.end());
    return r;
}

CommandReply Session::command(uint16_t cmd, ByteView data, int timeout_ms) {
    send_command(cmd, data);
    return receive_reply(timeout_ms);
}

}  // namespace tectrosigner
