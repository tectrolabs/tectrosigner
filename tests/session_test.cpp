/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <memory>
#include <stdexcept>
#include <string>

#include "core/session_internals.h"
#include "fake_device.h"
#include "keys.h"
#include "support.h"
#include "tectrosigner/device.h"
#include "core/session.h"
#include "tectrosigner/status.h"

using namespace tectrosigner;
using tectrosigner_test::FakeDevice;
using namespace tstest;

/* run f and say which kind of Error it threw, -1 if none, -2 for another exception */
template <typename F>
static int kind_of(F f, int *status = nullptr) {
    try {
        f();
    } catch (const Error &e) {
        if (status) {
            *status = e.status();
        }
        return static_cast<int>(e.kind());
    } catch (...) {
        return -2;
    }
    return -1;
}

static Key new_key() {
    return new_kem_key();
}

static void test_key_file() {
    const std::string dir = make_temp_dir("ts_keyfile_");
    check(!dir.empty(), "a temporary folder is made");
    Key k = new_key();
    const std::string good = dir + "/device.pub";
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> b(BIO_new_file(good.c_str(), "w"), BIO_free);
        PEM_write_bio_PUBKEY(b.get(), k.get());
    }
    PublicKeyFile pk = PublicKeyFile::load(good);
    check(pk.raw() == raw_public(k.get()) && pk.raw().size() == 1568, "the key file loads the raw key");
    const auto digest = crypto::sha256(pk.raw());
    static const char *hex = "0123456789abcdef";
    std::string want;
    for (int i = 0; i < 8; i++) {
        want += hex[digest[i] >> 4];
        want += hex[digest[i] & 15];
    }
    check(pk.serial() == want && pk.serial().size() == 16, "the serial is the first 16 hex digits of the SHA-256");

    const std::string junk = dir + "/junk.pub";
    {
        FILE *f = fopen(junk.c_str(), "w");
        fputs("not a key\n", f);
        fclose(f);
    }
    check(kind_of([&] { PublicKeyFile::load(junk); }) == static_cast<int>(ErrorKind::KeyFile),
          "a text file is refused");

    Key dsa(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87"));
    const std::string dsafile = dir + "/dsa.pub";
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> b(BIO_new_file(dsafile.c_str(), "w"), BIO_free);
        PEM_write_bio_PUBKEY(b.get(), dsa.get());
    }
    check(kind_of([&] { PublicKeyFile::load(dsafile); }) == static_cast<int>(ErrorKind::KeyFile),
          "an ML-DSA key is refused");
    bool io = false;
    try {
        PublicKeyFile::load(dir + "/missing.pub");
    } catch (const IoError &) {
        io = true;
    }
    check(io, "a missing file is an IoError");
    check(kind_of([&] { PublicKeyFile::from_raw(Bytes(1567)); }) == static_cast<int>(ErrorKind::KeyFile),
          "a raw key of the wrong size is refused");

    {
        /* remove_tree takes away read-only files and folders too (a private key file, a folder with a read-only mode) */
        const std::string tree = make_temp_dir("ts_tree_");
        std::filesystem::create_directories(tree + "/sub/deeper");
        std::ofstream(tree + "/sub/deeper/secret.txt") << "made-up test text";
        std::ofstream(tree + "/ro.txt") << "x";
        std::error_code ec;
        std::filesystem::permissions(tree + "/ro.txt", std::filesystem::perms::owner_read, ec);
        std::filesystem::permissions(tree + "/sub/deeper/secret.txt", std::filesystem::perms::owner_read, ec);
        std::filesystem::permissions(tree + "/sub",
                                     std::filesystem::perms::owner_read | std::filesystem::perms::owner_exec, ec);
        check(!tree.empty() && remove_tree(tree) && !std::filesystem::exists(tree),
              "remove_tree removes read-only files");
        check(remove_tree(tree), "remove_tree of a folder that is gone is fine");
    }
    check(remove_tree(dir), "the test folder is removed");
}

static void test_codec() {
    Bytes key(32);
    for (size_t i = 0; i < 32; i++) {
        key[i] = static_cast<uint8_t>(i + 1);
    }
    FrameCodec c(key);
    Bytes plain = {9, 8, 7, 6, 5};
    Bytes f = c.seal(0x0102030405060708ULL, plain);
    check(f.size() == 3 + 5 + 16 && f[0] == 40 && f[1] == 5 && f[2] == 0, "frame header is type, length little endian");

    /* the same frame made by hand: AAD is the header, the nonce is four zero bytes and the counter little endian */
    const uint8_t nonce[12] = {0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1};
    Bytes body = crypto::aes256gcm_seal(key, ByteView(nonce, 12), ByteView(f.data(), 3), plain);
    check(Bytes(f.begin() + 3, f.end()) == body, "the frame equals AES-GCM with that nonce and AAD");

    Bytes back;
    check(c.open(0x0102030405060708ULL, f, back) && back == plain, "a frame opens with its counter");
    check(!c.open(0x0102030405060709ULL, f, back) && back.empty(), "another counter is refused");
    Bytes bad = f;
    bad[4] ^= 1;
    check(!c.open(0x0102030405060708ULL, bad, back), "a flipped bit is refused");
    bad = f;
    bad[1] = 4;
    check(!c.open(0x0102030405060708ULL, bad, back), "a wrong length field is refused");
    bad = f;
    bad[0] = 41;
    check(!c.open(0x0102030405060708ULL, bad, back), "a wrong type is refused");
    check(!c.open(1, ByteView(f.data(), 18), back), "a frame shorter than a tag is refused");

    Bytes big(kMaxFramePlaintext, 0x33);
    check(c.open(5, c.seal(5, big), back) && back == big, "a frame of 16384 bytes");
    bool threw = false;
    try {
        c.seal(0, Bytes(kMaxFramePlaintext + 1));
    } catch (const std::invalid_argument &) {
        threw = true;
    }
    check(threw, "16385 bytes are refused");
    threw = false;
    try {
        FrameCodec(Bytes(31));
    } catch (const std::invalid_argument &) {
        threw = true;
    }
    check(threw, "a key of 31 bytes is refused");
}

static void test_status_text() {
    const std::string s33 = status_text(33);
    check(s33.find("slot above 31") != std::string::npos && s33.find("equal secrets") != std::string::npos &&
                  s33.find("instance") == std::string::npos,
          "status 33 names only the cases a customer can cause");
    check(std::string(status_text(0)) == "success" && std::string(status_text(29)) == "unknown command" &&
                  std::string(status_text(200)) == "unknown status",
          "other status texts");
    check(std::string(status_text(47)) == "this unit is not set up for customer use. Contact TectroLabs.",
          "status 47 text");
}

static void test_session() {
    Key dev = new_key();
    PublicKeyFile pub = PublicKeyFile::from_raw(raw_public(dev.get()));
    FakeDevice fake(dev.get(), pub);

    std::unique_ptr<Session> s = Session::open(fake, pub);
    check(s != nullptr && SessionInternals::host_counter(*s) == 0 && SessionInternals::device_counter(*s) == 0,
          "the handshake gives a session at counter 0");

    CommandReply r = s->command(1);
    check(r.status == 0 && r.data.size() == 22 && std::string(r.data.begin(), r.data.begin() + 16) == pub.serial(),
          "INFO through the session");
    check(SessionInternals::host_counter(*s) == 1 && SessionInternals::device_counter(*s) == 1,
          "the counters advance together");

    Bytes data = {1, 2, 3, 4, 5, 6, 7};
    r = s->command(900, data);
    check(r.status == 0 && r.data == data, "a command with data is echoed");
    r = s->command(900, ByteView());
    check(r.status == 0 && r.data.empty(), "a command with no data");
    Bytes max(kMaxCommandPlaintext - 4, 0x42);
    r = s->command(900, max);
    check(r.status == 0 && r.data == max, "the biggest command (1024 bytes in all)");
    check(kind_of([&] { s->command(900, Bytes(kMaxCommandPlaintext - 3)); }) == -2,
          "a command that is too long is refused before sending");
    check(fake.frames_opened == 4, "the refused command was not sent");

    r = s->command(12345);
    check(r.status == 29, "an unknown command comes back as a status, not an exception");
    r = s->command(901);
    check(r.status == 0 && r.data.size() == kMaxFramePlaintext - 1 && r.data[0] == 0x5a,
          "the biggest reply (16384 bytes in the frame)");
    check(SessionInternals::host_counter(*s) == 6 && fake.last_counter_seen == 5,
          "the device saw the counters in order");

    /* replay: the same frame again is not answered */
    Bytes replay = SessionInternals::host_codec(*s).seal(0, Bytes{1, 0, 0, 0});
    const int refused = fake.frames_refused;
    SessionInternals::transport(*s).write(replay);
    uint8_t b;
    check(SessionInternals::transport(*s).read(&b, 1, 10) == 0 && fake.frames_refused == refused + 1,
          "a replayed frame gets no answer");
    r = s->command(1);
    check(r.status == 0, "the session still works after a refused frame");

    /* a new HELLO gives fresh keys and counters */
    std::unique_ptr<Session> s2 = Session::open(fake, pub);
    check(s2->command(1).status == 0 && SessionInternals::host_counter(*s2) == 1, "a new session starts again at 0");
}

static void test_device() {
    Key dev = new_key();
    PublicKeyFile pub = PublicKeyFile::from_raw(raw_public(dev.get()));
    FakeDevice fake(dev.get(), pub);
    std::unique_ptr<Device> d = Device::open(fake, pub);
    DeviceInfo i = d->info();
    check(i.serial == pub.serial() && i.firmware_major == 1 && i.firmware_minor == 5 &&
                  i.product == "TectroSigner PQ" && i.protocol_version == 1 && i.state == DeviceState::Uninitialized &&
                  i.protection == Protection::Hard && i.flags == 0,
          "Device::info reads every field");
    Bytes e = d->random_block(RandomSource::Entropy);
    check(e.size() == kRandomBlockBytes && e[1] == static_cast<uint8_t>(7 + 306), "a random block has 16000 bytes");
    check(d->random_block(RandomSource::Noise).size() == 16000, "a noise block");
    bool refused = false;
    try {
        d->random_block(static_cast<RandomSource>(999));
    } catch (const std::invalid_argument &) {
        refused = true;
    }
    check(refused, "a value that is not a source is refused before anything is sent");
}

static void test_failures() {
    Key dev = new_key();
    PublicKeyFile pub = PublicKeyFile::from_raw(raw_public(dev.get()));
    int st = 0;

    { /* no answer to HELLO */
        FakeDevice f(dev.get(), pub);
        f.hello_silent = true;
        SessionOptions o;
        o.hello_timeout_ms = 10;
        check(kind_of([&] { Session::open(f, pub, o); }) == static_cast<int>(ErrorKind::NoAnswer), "silence to HELLO");
    }
    { /* a plain refusal of HELLO */
        FakeDevice f(dev.get(), pub);
        f.hello_status = 46;
        check(kind_of([&] { Session::open(f, pub); }, &st) == static_cast<int>(ErrorKind::DeviceStatus) && st == 46,
              "a self-test status to HELLO is reported with its number");
    }
    { /* the wrong key file: the device derives other keys and says nothing to the first frame */
        Key other = new_key();
        PublicKeyFile wrong = PublicKeyFile::from_raw(raw_public(other.get()));
        FakeDevice f(dev.get(), wrong); /* the device holds the key of dev, the host encapsulates to other */
        std::unique_ptr<Session> s = Session::open(f, wrong);
        check(kind_of([&] { s->command(1, ByteView(), 10); }) == static_cast<int>(ErrorKind::NoAnswer) &&
                      f.frames_refused == 1,
              "a device with another key stays silent to the first command");
    }
    { /* damaged replies */
        FakeDevice f(dev.get(), pub);
        std::unique_ptr<Session> s = Session::open(f, pub);
        f.tamper_next = FakeDevice::FlipBit;
        check(kind_of([&] { s->command(1); }) == static_cast<int>(ErrorKind::BadFrame), "a flipped bit in the reply");
        check(SessionInternals::device_counter(*s) == 0 && SessionInternals::host_counter(*s) == 0,
              "a bad reply does not advance the counters");
    }
    {
        FakeDevice f(dev.get(), pub);
        std::unique_ptr<Session> s = Session::open(f, pub);
        f.tamper_next = FakeDevice::Truncate;
        check(kind_of([&] { s->command(1); }) == static_cast<int>(ErrorKind::Truncated),
              "a reply that stops in the middle");
    }
    {
        FakeDevice f(dev.get(), pub);
        std::unique_ptr<Session> s = Session::open(f, pub);
        f.tamper_next = FakeDevice::BadLength;
        check(kind_of([&] { s->command(1); }) == static_cast<int>(ErrorKind::BadFrame),
              "a reply with a length of 16385");
    }
    {
        FakeDevice f(dev.get(), pub);
        std::unique_ptr<Session> s = Session::open(f, pub);
        f.tamper_next = FakeDevice::PlainStatus;
        check(kind_of([&] { s->command(1); }, &st) == static_cast<int>(ErrorKind::BadFrame) && st == -1,
              "a plain status instead of a frame is a fault of the connection, not a status of the command");
        /* the frame may have been used by the device, so the same counter must never seal another message */
        const int writes_before = f.frames_opened + f.frames_refused;
        bool refused = false;
        try {
            s->command(1);
        } catch (const std::logic_error &) {
            refused = true;
        }
        check(refused && f.frames_opened + f.frames_refused == writes_before,
              "after a plain status the session seals nothing more, no frame reuses the counter");
    }
}

/* A port that delivers the frame to the device and then reports that the write failed. */
class WriteThenFail : public Transport {
public:
    explicit WriteThenFail(FakeDevice &d) : d_(d) {}

    bool fail_next = false;
    int writes = 0;

    size_t read(uint8_t *b, size_t n, int t) override { return d_.read(b, n, t); }

    void write(ByteView v) override {
        writes++;
        d_.write(v);
        if (fail_next) {
            fail_next = false;
            throw IoError("write failed after the frame went out");
        }
    }

    void discard_input(int q) override { d_.discard_input(q); }

private:
    FakeDevice &d_;
};

/* A frame that may have reached the device: a failed write must not let the same counter seal another message. */
static void test_write_failure() {
    Key key = new_key();
    PublicKeyFile pub = public_key_file(key.get());
    FakeDevice f(key.get(), pub);
    WriteThenFail port(f);
    std::unique_ptr<Session> s = Session::open(port, pub);
    check(s->command(1).status == 0, "a command works");
    port.fail_next = true;
    check(kind_of([&] { s->command(1); }) == -2, "a write that fails is reported");
    const int writes = port.writes;
    const int opened = f.frames_opened;
    bool refused = false;
    try {
        s->command(1);
    } catch (const std::logic_error &) {
        refused = true;
    }
    check(refused && port.writes == writes && f.frames_opened == opened && f.frames_refused == 0,
          "after a failed write the session seals nothing more, no second frame carries the same counter");
}

int main() {
    test_key_file();
    test_codec();
    test_status_text();
    test_session();
    test_device();
    test_failures();
    test_write_failure();
    return summary("session");
}
