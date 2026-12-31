/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
/* The command line of the real tsigner program, for the cases that end before a device is opened: the usage text, the
 * refusals of option combinations and arguments, and the `verify` command, which needs no device. Argument 1 is the
 * path of tsigner and argument 2 the file with the expected usage text. */
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "keys.h"
#include "mldsa_vector.h"
#include "support.h"
#include "tectrosigner/version.h"

using namespace tectrosigner_test;
using namespace tstest;

struct Run {
    int rc = -1;
    std::string out, err;
};

static std::string g_program, g_dir;

/* Runs tsigner with the arguments, standard input closed, and collects the two output streams. */
static Run run(const std::vector<std::string> &args) {
    const std::string out = g_dir + "/out.txt", err = g_dir + "/err.txt";
    const pid_t pid = fork();
    if (pid == 0) {
        if (!std::freopen("/dev/null", "r", stdin) || !std::freopen(out.c_str(), "w", stdout) ||
            !std::freopen(err.c_str(), "w", stderr)) {
            _exit(125);
        }
        std::vector<char *> argv = {const_cast<char *>(g_program.c_str())};
        for (const std::string &a : args) {
            argv.push_back(const_cast<char *>(a.c_str()));
        }
        argv.push_back(nullptr);
        execv(g_program.c_str(), argv.data());
        _exit(127);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    Run r;
    r.rc = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    r.out = read_file(out);
    r.err = read_file(err);
    return r;
}

/* The program ends with 2 and the message, with nothing on standard output. */
static void refused(const std::vector<std::string> &args, const std::string &message) {
    const Run r = run(args);
    std::string what = "tsigner";
    for (const std::string &a : args) {
        what += " " + a;
    }
    check(r.rc == 2 && r.out.empty() && r.err == message + "\n", what + " is refused with: " + message);
}

static void test_usage(const std::string &golden) {
    /* the first line has the version of the library, which the file holds as @VERSION@ so that it never goes stale */
    std::string usage = read_file(golden);
    const size_t at = usage.find("@VERSION@");
    if (at != std::string::npos) {
        usage.replace(at, 9, tectrosigner::version());
    }
    check(usage.size() > 1000 && usage.find("\nusage: tsigner ") != std::string::npos,
          "the expected usage text was read");
    Run r = run({});
    check(r.rc == 2 && r.out.empty() && r.err == usage, "no arguments print the usage text and give 2");
    const std::vector<std::vector<std::string>> same = {
            {"-x"},
            {"-p"},
            {"k.pub"},
            {"-q", "k.pub"},
            {"info"},
            {"k.pub", "info", "extra"},
            {"k.pub", "bogus"},
            {"k.pub", "stream", "-n", "2"},
            {"-n", "0", "k.pub", "info"},
            {"k.pub", "login", "nobody"},
            {"k.pub", "unblock", "root"},
            {"verify", "a", "b"},
            {"k.pub", "pubkey"},
            {"k.pub", "keygen", "1"},
            {"k.pub", "sign", "1"},
    };
    for (const auto &a : same) {
        r = run(a);
        check(r.rc == 2 && r.out.empty() && r.err == usage,
              "usage for: " + (a.empty() ? std::string() : a[0]) + " ...");
    }
}

static void test_refusals() {
    refused({"-q", "-l"}, "-q has no use with -l, which only prints");
    refused({"-b", "0", "k.pub", "entropy"},
            "-b is a number of bytes, at least 1, with an optional K, M, G or T (powers of 1024)");
    refused({"-b", "12X", "k.pub", "entropy"},
            "-b is a number of bytes, at least 1, with an optional K, M, G or T (powers of 1024)");
    refused({"-n", "2", "-b", "100", "k.pub", "entropy"}, "-n and -b cannot be used together");
    refused({"-b", "100", "k.pub", "info"}, "-b works only with entropy, noise, noise1 and noise2");
    refused({"-b", "5", "k.pub", "stream"}, "-b works only with entropy, noise, noise1 and noise2");
    refused({"-s", "k.pub", "entropy"}, "-s works only with entropy, noise, noise1 and noise2 together with -o");
    refused({"-s", "-o", "f", "k.pub", "info"},
            "-s works only with entropy, noise, noise1 and noise2 together with -o");
    refused({"-s", "k.pub", "stream"}, "stream has no statistics, it takes no -s");
    refused({"-n", "2", "k.pub", "stream"}, "stream runs until it is interrupted, it takes no -n, -b or -o");
    refused({"-o", "x", "k.pub", "stream"}, "stream runs until it is interrupted, it takes no -n, -b or -o");
    refused({"k.pub", "pubkey", "99"}, "the slot is a number from 0 to 31");
    refused({"k.pub", "pubkey", "abc"}, "the slot is a number from 0 to 31");
    refused({"k.pub", "label", "-1", "x"}, "the slot is a number from 0 to 31");
    refused({"k.pub", "delete", "32"}, "the slot is a number from 0 to 31");
    /* the first refusal wins, in the order of the program */
    refused({"-n", "2", "-b", "100", "-s", "k.pub", "info"}, "-n and -b cannot be used together");
}

static void test_other_outcomes() {
    Run r = run({"-V"});
    check(r.rc == 0 && r.err.empty() && r.out.rfind("tsigner for ", 0) == 0 &&
                  r.out.find("OpenSSL: ") != std::string::npos &&
                  r.out.find("library: tectrosigner ") != std::string::npos,
          "-V prints the build text and gives 0");
    r = run({"/nonexistent.pub", "info"});
    check(r.rc == 1 && r.out.empty() && r.err == "cannot read /nonexistent.pub\n", "a missing key file gives 1");
    r = run({"--", "-x", "info"});
    check(r.rc == 1 && r.err == "cannot read -x\n", "-- ends the options, so -x is the key file");
    r = run({"-q", "/nonexistent.pub", "info"});
    check(r.rc == 1 && r.out.empty() && r.err == "cannot read /nonexistent.pub\n", "-q does not change an error");
    r = run({"-l"});
    check(r.rc == 0 && r.err.empty() && !r.out.empty(), "-l lists the devices (or says there are none) and gives 0");
}

/* The device key file is read first, then a warning if others can read it. The program goes on, here to the port. */
static void test_key_file_warning() {
    const std::string key = g_dir + "/device-test.pub";
    {
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> k(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-1024"),
                                                              EVP_PKEY_free);
        std::unique_ptr<BIO, decltype(&BIO_free)> b(BIO_new_file(key.c_str(), "w"), BIO_free);
        PEM_write_bio_PUBKEY(b.get(), k.get());
    }
    const std::string port = g_dir + "/no-such-port";
    const std::string warning =
            "warning: " + key + " can be read by other users. The device key file must be private: chmod 600 " + key;

    chmod(key.c_str(), 0644);
    Run r = run({"-p", port, key, "info"});
    check(r.rc == 1 && r.err.find(warning + "\n") == 0 && r.err.find("cannot open " + port) != std::string::npos,
          "a device key file that others can read: the warning, then the program goes on");
    r = run({"-q", "-p", port, key, "info"});
    check(r.rc == 1 && r.err.find("warning") == std::string::npos &&
                  r.err.find("cannot open " + port) != std::string::npos,
          "-q hides the warning");
    chmod(key.c_str(), 0600);
    r = run({"-p", port, key, "info"});
    check(r.rc == 1 && r.err.find("warning") == std::string::npos &&
                  r.err.find("cannot open " + port) != std::string::npos,
          "a private device key file gives no warning");
    /* a file that other users can write, or a link, is refused before anything else happens, also with -q */
    chmod(key.c_str(), 0664);
    r = run({"-p", port, key, "info"});
    check(r.rc == 1 && r.err.find("refused: " + key + " can be written by other users") == 0 &&
                  r.err.find("chmod 600 " + key) != std::string::npos && r.err.find("cannot open") == std::string::npos,
          "a device key file that others can write is refused");
    r = run({"-q", "-p", port, key, "info"});
    check(r.rc == 1 && r.err.find("refused:") == 0, "-q does not hide a refusal");
    chmod(key.c_str(), 0600);
    const std::string link = g_dir + "/device-link.pub";
    if (symlink(key.c_str(), link.c_str()) != 0) {
        check(false, "symlink");
    }
    r = run({"-p", port, link, "info"});
    check(r.rc == 1 && r.err.find("refused: " + link + " is a symbolic link") == 0 &&
                  r.err.find("cannot open") == std::string::npos,
          "a device key file that is a link is refused");
    std::remove(link.c_str());
    /* the folder of the key file must not be writable by others, or the file could be replaced */
    const std::string open_dir = g_dir + "/open-folder";
    mkdir(open_dir.c_str(), 0775);
    chmod(open_dir.c_str(), 0775);
    const std::string in_open = open_dir + "/device.pub";
    {
        std::ifstream src(key, std::ios::binary);
        std::ofstream dst(in_open, std::ios::binary);
        dst << src.rdbuf();
    }
    chmod(in_open.c_str(), 0600);
    r = run({"-p", port, in_open, "info"});
    check(r.rc == 1 && r.err.find("refused: the folder " + open_dir + " of the device key file " + in_open) == 0 &&
                  r.err.find("chmod 700 " + open_dir) != std::string::npos,
          "a key file in a folder that others can write is refused, with the fix");
    chmod(open_dir.c_str(), 0700);
    r = run({"-p", port, in_open, "info"});
    check(r.rc == 1 && r.err.find("refused") == std::string::npos, "and after chmod 700 it is not refused");
    std::remove(in_open.c_str());
    std::remove(open_dir.c_str());
    /* a FIFO as the key file must not hang the program: it is refused as soon as the open file is looked at */
    const std::string fifo = g_dir + "/device-fifo.pub";
    std::remove(fifo.c_str());
    if (mkfifo(fifo.c_str(), 0600) != 0) {
        check(false, "mkfifo");
    }
    const auto t0 = std::chrono::steady_clock::now();
    r = run({"-p", port, fifo, "info"});
    const long long took =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    check(r.rc == 1 && r.err.find("refused: " + fifo + " is not a regular file") == 0 && took < 5000,
          "a FIFO as the device key file is refused at once and does not block");
    std::remove(fifo.c_str());
    std::remove(key.c_str());
}

static void test_verify() {
    const std::string pk = g_dir + "/k.pub", msg = g_dir + "/m.bin", sig = g_dir + "/s.bin", bad = g_dir + "/bad.bin";
    write_file(pk, kv_mldsa_pk, sizeof kv_mldsa_pk);
    write_file(msg, kv_mldsa_msg, sizeof kv_mldsa_msg);
    write_file(sig, kv_mldsa_sig, sizeof kv_mldsa_sig);
    uint8_t other[sizeof kv_mldsa_msg];
    for (size_t i = 0; i < sizeof other; i++) {
        other[i] = static_cast<uint8_t>(kv_mldsa_msg[i] ^ 1);
    }
    write_file(bad, other, sizeof other);

    Run r = run({"verify", pk, msg, sig});
    check(r.rc == 0 && r.err.empty() && r.out == "VALID: ML-DSA-87 signature verified with OpenSSL\n",
          "verify accepts a good signature");
    r = run({"verify", pk, bad, sig});
    check(r.rc == 1 && r.err.empty() &&
                  r.out == "NOT VALID: the signature does not verify for this message and signing public key\n",
          "verify refuses another message");
    r = run({"verify", pk, msg, msg});
    check(r.rc == 1 && r.out == "NOT VALID: a signature is 4627 bytes, " + msg + " is 48\n",
          "verify refuses a short signature");
    r = run({"verify", msg, msg, sig});
    check(r.rc == 1 && r.err == msg + " is 48 bytes, a signing public key is 2592\n",
          "verify refuses a short public key");
    r = run({"verify", g_dir + "/none", msg, sig});
    check(r.rc == 1 && r.err.rfind("cannot open " + g_dir + "/none: ", 0) == 0, "verify reports a missing file");
    r = run({"-q", "verify", pk, msg, sig});
    check(r.rc == 0 && r.out.empty(), "-q hides the VALID line");
}

int main(int argc, char **argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: options_test <tsigner> <usage text file>\n");
        return 2;
    }
    g_program = argv[1];
    g_dir = make_temp_dir("tsigner-options-");
    test_usage(argv[2]);
    test_refusals();
    test_other_outcomes();
    test_key_file_warning();
    test_verify();
    return summary("options");
}
