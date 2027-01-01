/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/* The lines that the module writes to its log. People look in the log for the reason of a failure, so its text is
 * part of what the module does, and these tests pin it. A line is checked without its time stamp. */

#include <openssl/pem.h>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "core/key_file_warnings.h"
#include "core/text_escape.h"
#include "log.h"
#include "rig.h"
#include "support.h"

static std::string g_dir;

static std::vector<std::string> log_lines(const std::string &path) {
    std::vector<std::string> out;
    std::ifstream f(path);
    std::string line;
    while (std::getline(f, line)) {
        out.push_back(line.size() > 20 ? line.substr(20) : line);
    }
    return out;
}

static int count_of(const std::vector<std::string> &v, const std::string &text) {
    int n = 0;
    for (const std::string &l : v) {
        n += l == text;
    }
    return n;
}

static bool any_starts(const std::vector<std::string> &v, const std::string &prefix) {
    for (const std::string &l : v) {
        if (l.compare(0, prefix.size(), prefix) == 0) {
            return true;
        }
    }
    return false;
}

/* The slot of the first device, without asking for its token info (that would save an answer for two seconds). */
static CK_SLOT_ID first_slot(Rig &r) {
    CK_ULONG n = 1;
    CK_SLOT_ID id = 0;
    r.f->C_GetSlotList(CK_FALSE, &id, &n);
    return id;
}

static void start_with_log(Rig &r, const std::string &name) {
    r.log_path = g_dir + "/" + name + ".log";
    std::remove(r.log_path.c_str());
    r.start();
}

/* The first scan, a missing key file and what the configuration says. */
static void test_start_up() {
    Rig r(1, false);
    r.log_path = g_dir + "/startup.log";
    Config config;
    config.log_path = r.log_path;
    config.problems = {"line 3: unknown setting"};
    config.key_paths = {g_dir + "/no-such-key.pub"};
    std::remove(r.log_path.c_str());
    testing::install(std::unique_ptr<DeviceProvider>(new FakeProvider(r.world)), config);
    r.started = r.f->C_Initialize(nullptr) == CKR_OK;
    const std::vector<std::string> v = log_lines(r.log_path);
    check(count_of(v, "configuration: line 3: unknown setting") == 1, "a problem of the configuration is logged");
    check(any_starts(v, "key files: ") && v.size() >= 3, "a key file that cannot be used is logged");
    check(count_of(v, "device " + r.world.units[0]->pub.serial() + " has no key file, it is not shown") == 1,
          "a device without a key file is named in the log");
    CK_ULONG n = 0;
    r.f->C_GetSlotList(CK_FALSE, nullptr, &n);
    check(n == 0, "and it has no slot");
    const std::vector<std::string> w = log_lines(r.log_path);
    check(count_of(w, "device " + r.world.units[0]->pub.serial() + " has no key file, it is not shown") == 1,
          "and the later scans do not name it again");
}

/* A key file that appears later is found, at most once a second. */
static void test_key_file_appears() {
    Rig r(1, false);
    const std::string dir = g_dir + "/keys";
    std::filesystem::create_directory(dir);
    tstest::make_private(dir); /* the module refuses a keys folder that others can write, whatever the umask */
    Config config;
    config.log_path = g_dir + "/appears.log";
    config.key_paths = {dir};
    std::remove(config.log_path.c_str());
    testing::install(std::unique_ptr<DeviceProvider>(new FakeProvider(r.world)), config);
    r.started = r.f->C_Initialize(nullptr) == CKR_OK;
    CK_ULONG n = 0;
    r.f->C_GetSlotList(CK_FALSE, nullptr, &n);
    check(n == 0, "no key file, no slot");
    FILE *f = std::fopen((dir + "/device.pub").c_str(), "w");
    check(f != nullptr && PEM_write_PUBKEY(f, r.world.units[0]->key.get()) == 1, "the key file was written");
    if (f) {
        std::fclose(f);
    }
    tstest::make_private(dir + "/device.pub"); /* whatever the umask, or the module refuses the file */
    r.f->C_GetSlotList(CK_FALSE, nullptr, &n);
    check(n == 0, "a second later it is looked for, not before");
    wait_ms(1100);
    r.f->C_GetSlotList(CK_FALSE, nullptr, &n);
    check(n == 1, "after a second the key file is read and the device has a slot");
    const std::string unkeyed = "device " + r.world.units[0]->pub.serial() + " has no key file, it is not shown";
    check(count_of(log_lines(config.log_path), unkeyed) == 1,
          "the missing key file was named once, before it was found");
    r.world.units[0]->plugged = false;
    r.f->C_GetSlotList(CK_FALSE, nullptr, &n);
    r.world.units[0]->plugged = true;
    r.f->C_GetSlotList(CK_FALSE, nullptr, &n);
    check(count_of(log_lines(config.log_path), unkeyed) == 1, "and not again when the device comes back");
}

/* The failures of the connection, one by one. */
static void test_connection_failures() {
    {
        Rig r(1, false);
        start_with_log(r, "busy");
        Unit &u = *r.world.units[0];
        const CK_SLOT_ID id = first_slot(r);
        u.busy = true;
        CK_SESSION_HANDLE h = 0;
        check_rv(r.f->C_OpenSession(id, CKF_SERIAL_SESSION, nullptr, nullptr, &h), CKR_DEVICE_ERROR, "a busy port");
        const std::vector<std::string> v = log_lines(r.log_path);
        check(count_of(v, "port busy: cannot open " + u.port + ": the port is busy") == 1, "the busy port is logged");
        /* the token info reads the same port and says the same in its own words */
        CK_TOKEN_INFO ti;
        check_rv(r.f->C_GetTokenInfo(id, &ti), CKR_OK, "the token info of a device whose port is busy");
        const std::vector<std::string> w = log_lines(r.log_path);
        check(count_of(w, "the port is busy, the token info of " + u.pub.serial() + " is not read") == 1,
              "the busy port is logged for the token info too");
    }
    {
        /* the device is unplugged just after the last scan, so the module still believes that it is there */
        Rig r(1, false);
        start_with_log(r, "gone");
        Unit &u = *r.world.units[0];
        bool seen = false;
        for (int attempt = 0; attempt < 5 && !seen; attempt++) {
            u.plugged = true;
            const CK_SLOT_ID id = first_slot(r);
            u.plugged = false;
            CK_SESSION_HANDLE h = 0;
            seen = r.f->C_OpenSession(id, CKF_SERIAL_SESSION, nullptr, nullptr, &h) == CKR_DEVICE_ERROR;
        }
        check(seen, "a device that is gone before the port is opened gives CKR_DEVICE_ERROR");
        check(count_of(log_lines(r.log_path),
                       "cannot open the port: cannot open " + u.port + ": No such file or directory") >= 1,
              "that is logged");
        seen = false;
        for (int attempt = 0; attempt < 5 && !seen; attempt++) {
            u.plugged = true;
            wait_ms(2100); /* no saved answer of the token info is left */
            const CK_SLOT_ID id = first_slot(r);
            u.plugged = false;
            CK_TOKEN_INFO ti;
            r.f->C_GetTokenInfo(id, &ti);
            seen = any_starts(log_lines(r.log_path), "cannot read the token info: cannot open " + u.port);
        }
        check(seen, "a token info that cannot open the port is logged");
    }
    {
        Rig r(1, false);
        start_with_log(r, "refused");
        Unit &u = *r.world.units[0];
        u.fake.hello_status = 27;
        CK_SESSION_HANDLE h = 0;
        check_rv(r.f->C_OpenSession(r.slot_of(u), CKF_SERIAL_SESSION, nullptr, nullptr, &h), CKR_DEVICE_ERROR,
                 "refused");
        check(any_starts(log_lines(r.log_path), "the device did not accept a session: "),
              "a refused session is logged");
    }
}

/* A command that fails on a session that is open. */
static void test_command_failures() {
    {
        Rig r(1, false);
        start_with_log(r, "port-failed");
        Unit &u = *r.world.units[0];
        const CK_SLOT_ID id = r.slot_of(u);
        const CK_SESSION_HANDLE h = r.open(id);
        check(h != 0, "a session");
        u.broken = true;
        CK_BYTE out[8];
        check_rv(r.f->C_GenerateRandom(h, out, sizeof out), CKR_DEVICE_REMOVED, "the port fails");
        check(any_starts(log_lines(r.log_path), "the port failed: device unplugged"), "a failed port is logged");
    }
    {
        Rig r(1, false);
        start_with_log(r, "no-answer");
        Unit &u = *r.world.units[0];
        const CK_SLOT_ID id = r.slot_of(u);
        const CK_SESSION_HANDLE h = r.open(id);
        u.fake.silent_replies = 30;
        CK_BYTE out[8];
        check_rv(r.f->C_GenerateRandom(h, out, sizeof out), CKR_DEVICE_ERROR, "the device does not answer");
        const std::vector<std::string> v = log_lines(r.log_path);
        check(any_starts(v, "the device stopped answering: no answer"), "a session that failed is logged");
    }
}

/* A signature that does not verify is logged, for the single part call and for the multi part one. */
static void test_bad_signature() {
    Rig r(1, false);
    start_with_log(r, "bad-signature");
    Unit &u = *r.world.units[0];
    std::shared_ptr<EVP_PKEY> key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87"), EVP_PKEY_free);
    FakeDevice::Slot &s = u.fake.slots[3];
    s.state = 1;
    s.locked = true;
    s.label = "k";
    s.created = 1700000000;
    s.key = key;
    s.pk = raw_public(key.get());
    const CK_SLOT_ID id = r.slot_of(u);
    const CK_SESSION_HANDLE h = r.open(id);
    check_rv(r.login(h, kUser), CKR_OK, "login");
    CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE a = {CKA_CLASS, &cls, sizeof cls};
    CK_OBJECT_HANDLE priv = 0;
    CK_ULONG n = 0;
    r.f->C_FindObjectsInit(h, &a, 1);
    r.f->C_FindObjects(h, &priv, 1, &n);
    r.f->C_FindObjectsFinal(h);
    check(n == 1, "the private key is found");
    CK_MECHANISM m = {CKM_ML_DSA, nullptr, 0};
    CK_BYTE msg[3] = {1, 2, 3};
    std::vector<CK_BYTE> sig(4627);
    CK_ULONG len = sig.size();
    const std::string bad = "the signature of the device did not verify, it was not returned";
    u.fake.corrupt_signature = true;
    r.f->C_SignInit(h, &m, priv);
    check_rv(r.f->C_Sign(h, msg, sizeof msg, sig.data(), &len), CKR_DEVICE_ERROR, "a bad signature");
    check(count_of(log_lines(r.log_path), bad) == 1, "the single part call logs it");
    r.f->C_SignInit(h, &m, priv);
    r.f->C_SignUpdate(h, msg, sizeof msg);
    len = sig.size();
    check_rv(r.f->C_SignFinal(h, sig.data(), &len), CKR_DEVICE_ERROR, "a bad signature in the last part");
    check(count_of(log_lines(r.log_path), bad) == 2, "the multi part call logs it too");
}

/* A provider that cannot list the devices. */
class BrokenProvider : public DeviceProvider {
public:
    std::vector<UsbDevice> list_devices() override { throw std::runtime_error("no list"); }

    std::unique_ptr<Transport> open_transport(const std::string &) override { throw IoError("no port"); }
};

static void test_list_fails() {
    Rig r(0, false);
    Config config;
    config.log_path = g_dir + "/list.log";
    std::remove(config.log_path.c_str());
    testing::install(std::unique_ptr<DeviceProvider>(new BrokenProvider), config);
    r.started = r.f->C_Initialize(nullptr) == CKR_OK;
    check(r.started, "the module starts without a list of devices");
    check(count_of(log_lines(config.log_path), "cannot list the devices: no list") == 1, "a failed list is logged");
}

/* The log file is private, append only and never a link, and no control character reaches it. */
static void test_log_file_safety() {
    using tectrosigner::escape_control;
    check(escape_control("plain text, ünïcode ok") == "plain text, ünïcode ok",
          "printable text and UTF-8 stay as they are");
    check(escape_control("a\nb\r\tc\x1b[31m\x7f") == "a\\x0ab\\x0d\\x09c\\x1b[31m\\x7f",
          "line breaks, the escape character and the delete character are written as hex");
    check(escape_control("x\xc2\x9b\x31y") ==
                  "x\\xc2\\x9b"
                  "1y",
          "a C1 control in UTF-8 (the single character CSI) is escaped");
    check(escape_control("bad\xff\xc0\x80") == "bad\\xff\\xc0\\x80", "bytes that are not valid UTF-8 are escaped");
    check(escape_control("a\\b") == "a\\\\b", "the backslash is written as two backslashes");
    check(escape_control("\\x0a") == "\\\\x0a" && escape_control("\n") == "\\x0a",
          "a typed backslash x 0 a differs from a real line break");
    check(escape_control("a\xe2\x80\xae"
                         "b") == "a\\u{202E}b",
          "a right to left override is written as \\u{202E}");
    check(escape_control("\xe2\x81\xa6x\xe2\x81\xa9") == "\\u{2066}x\\u{2069}", "isolates are written as \\u{XXXX}");
    check(escape_control("\xe2\x80\x8e\xe2\x80\x8f\xd8\x9c") == "\\u{200E}\\u{200F}\\u{061C}",
          "the direction marks are written as \\u{XXXX}");
    check(escape_control("a\xe2\x80\x8b\xe2\x80\x8c\xe2\x80\x8d\xe2\x81\xa0\xef\xbb\xbfz") ==
                  "a\\u{200B}\\u{200C}\\u{200D}\\u{2060}\\u{FEFF}z",
          "zero width characters are written as \\u{XXXX}");
    check(escape_control("\xe2\x80\xae\xe2\x80") == "\\u{202E}\\xe2\\x80", "a cut off character is written as bytes");
    check(escape_control("\xe2\x80\x93 \xc3\xa9") == "\xe2\x80\x93 \xc3\xa9", "other valid UTF-8 stays as it is");

#ifndef _WIN32
    const std::string target = g_dir + "/victim.txt";
    const std::string link = g_dir + "/linked.log";
    std::remove(target.c_str());
    std::remove(link.c_str());
    if (symlink(target.c_str(), link.c_str()) != 0) {
        check(false, "symlink");
    }
    tectrosigner::pkcs11::log_set_path(link);
    tectrosigner::pkcs11::log_line("through a link");
    check(!std::filesystem::exists(target), "a log that is a link is not followed, nothing is written to the target");
    std::remove(link.c_str());

    const std::string path = g_dir + "/safe.log";
    std::remove(path.c_str());
    tectrosigner::pkcs11::log_set_path(path);
    tectrosigner::pkcs11::log_line("serial 12\x1b[2Jab\nforged line");
    tectrosigner::pkcs11::log_set_path("");
    struct stat st;
    check(stat(path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "the log file is made private (0600)");

    /* a FIFO in the place of the log must not block the module, with a reader or without one, and nothing is written */
    const std::string fifo = g_dir + "/fifo.log";
    std::remove(fifo.c_str());
    if (mkfifo(fifo.c_str(), 0600) != 0) {
        check(false, "mkfifo");
    }
    const auto t0 = std::chrono::steady_clock::now();
    tectrosigner::pkcs11::log_set_path(fifo);
    tectrosigner::pkcs11::log_line("no reader");
    const int reader = open(fifo.c_str(), O_RDONLY | O_NONBLOCK);
    tectrosigner::pkcs11::log_line("with a reader");
    char buf[64];
    const ssize_t got = reader >= 0 ? read(reader, buf, sizeof buf) : -1;
    const long long took =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    check(took < 5000 && got <= 0, "a FIFO as the log does not block the module and receives nothing");
    if (reader >= 0) {
        close(reader);
    }
    tectrosigner::pkcs11::log_set_path("");
    std::remove(fifo.c_str());

    /* an existing log file that group or others can use is not used: it may be a file that a configuration aimed the
     * module at (a script, for example), and the log is private as the module makes it */
    const std::string loose = g_dir + "/loose.log";
    std::remove(loose.c_str());
    {
        std::ofstream make(loose);
    }
    for (const mode_t mode : {mode_t(0664), mode_t(0644), mode_t(0640), mode_t(0604)}) {
        chmod(loose.c_str(), mode);
        tectrosigner::pkcs11::log_set_path(loose);
        tectrosigner::pkcs11::log_line("must not be written");
        tectrosigner::pkcs11::log_set_path("");
        check(log_lines(loose).empty(), "a log file that group or others can use is not used (mode " +
                                                std::to_string(static_cast<int>(mode & 0777)) + ")");
    }
    chmod(loose.c_str(), 0600);
    tectrosigner::pkcs11::log_set_path(loose);
    tectrosigner::pkcs11::log_line("now it can be written");
    tectrosigner::pkcs11::log_set_path("");
    check(log_lines(loose).size() == 1, "and after chmod 600 it is used");
    /* an existing file of the user with mode 644 (a login script) does not get lines appended */
    const std::string script = g_dir + "/script.sh";
    {
        std::ofstream make(script);
        make << "echo hello\n";
    }
    chmod(script.c_str(), 0644);
    tectrosigner::pkcs11::log_set_path(script);
    tectrosigner::pkcs11::log_line("configuration: line 3: unknown setting x; echo pwned");
    tectrosigner::pkcs11::log_set_path("");
    check(log_lines(script).size() == 1, "a login script with mode 644 as the log gets no line");
    const std::vector<std::string> v = log_lines(path);
    check(v.size() == 1 && v[0] == "serial 12\\x1b[2Jab\\x0aforged line",
          "control characters of a logged text are escaped, so one line stays one line");
#else
    /* Windows: the log is a regular file that only the user can use, made private when the module makes it */
    const std::string path = g_dir + "/safe.log";
    std::remove(path.c_str());
    tectrosigner::pkcs11::log_set_path(path);
    tectrosigner::pkcs11::log_line("serial 12\x1b[2Jab\nforged line");
    tectrosigner::pkcs11::log_set_path("");
    const std::vector<std::string> v = log_lines(path);
    check(v.size() == 1 && v[0] == "serial 12\\x1b[2Jab\\x0aforged line",
          "control characters of a logged text are escaped, so one line stays one line");
    check(tectrosigner::detail::world_rights(path) == 0 && tectrosigner::detail::owner_acceptable_of_path(path),
          "the log file is made private and is owned by the user");
    /* a log file that Users can read is not used */
    const std::string open_log = g_dir + "/open.log";
    {
        std::ofstream make(open_log);
    }
    check(tstest::grant_users(open_log, FILE_GENERIC_READ), "the test can change the list of the log file");
    tectrosigner::pkcs11::log_set_path(open_log);
    tectrosigner::pkcs11::log_line("must not be written");
    tectrosigner::pkcs11::log_set_path("");
    check(log_lines(open_log).empty(), "a log file that Users can read is not used");
    /* a folder in the place of the log is not used and does not stop the module */
    tectrosigner::pkcs11::log_set_path(g_dir);
    tectrosigner::pkcs11::log_line("a folder");
    tectrosigner::pkcs11::log_set_path("");
#endif
}

int main() {
    g_dir = tstest::make_temp_dir("pkcs11-log-");
    test_log_file_safety();
    test_start_up();
    test_key_file_appears();
    test_connection_failures();
    test_command_failures();
    test_bad_signature();
    test_list_fails();
    return summary("pkcs11 log");
}
