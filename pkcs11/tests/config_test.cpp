/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/* Tests of the configuration of the PKCS#11 module: the file, the environment and the key files. */

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "branding.h"
#include "config.h"
#include "core/key_file_warnings.h"
#include "keys.h"
#include "support.h"

using namespace tectrosigner;
using namespace tectrosigner::pkcs11;
using namespace tstest;

static void set_env(const char *name, const std::string &value) {
#ifdef _WIN32
    _putenv_s(name, value.c_str());
#else
    setenv(name, value.c_str(), 1);
#endif
}

static void unset_env(const char *name) {
#ifdef _WIN32
    _putenv_s(name, "");
#else
    unsetenv(name);
#endif
}

static void write_file(const std::string &path, const std::string &text) {
    {
        std::ofstream out(path, std::ios::binary);
        out << text;
    }
    make_private(path); /* a file of a test never depends on the umask of the machine */
}

/* A PEM file with a new ML-KEM-1024 public key. Returns the serial that the module derives from it. */
static std::string write_key(const std::string &path) {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> k(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-1024"),
                                                          EVP_PKEY_free);
    std::unique_ptr<BIO, decltype(&BIO_free)> b(BIO_new_file(path.c_str(), "w"), BIO_free);
    PEM_write_bio_PUBKEY(b.get(), k.get());
    b.reset();
    make_private(path); /* the module refuses a device key file that others can write, whatever the umask */
    return PublicKeyFile::load(path).serial();
}

static bool has_problem(const std::vector<std::string> &p, const std::string &part) {
    for (const std::string &s : p) {
        if (s.find(part) != std::string::npos) {
            return true;
        }
    }
    return false;
}

static void test_parse() {
    const std::string text =
            "# a comment\n"
            "\n"
            "keys = /srv/keys\n"
            "  key =  /srv/one.pub  \n"
            "port 1234ABCD5678EF90 = /dev/cuaU0\n"
            "port\t1111222233334444\t= COM5\n"
            "log = /tmp/ts.log\n"
            "keys = ~/more\n";
    Config c = Config::parse(text);
    check(c.problems.empty(), "a good file has no problems");
    check(c.key_paths.size() == 3 && c.key_paths[0] == "/srv/keys" && c.key_paths[1] == "/srv/one.pub",
          "keys and key lines");
    check(c.ports.size() == 2 && c.ports.at("1234abcd5678ef90") == "/dev/cuaU0",
          "a port line, the serial in lower case");
    check(c.ports.at("1111222233334444") == "COM5", "a port line with a tab");
    check(c.log_path == "/tmp/ts.log", "the log path");
    set_env("HOME", "/home/anna");
    Config d = Config::parse("keys = ~/more\n");
    check(d.key_paths.size() == 1 && d.key_paths[0] == "/home/anna/more", "~/ is the home folder");

    Config e = Config::parse("nonsense\nunknown = 1\nkeys =\nport 123 = /dev/x\nlog = /tmp/l\n");
    check(e.problems.size() == 4, "four problems: no =, unknown setting, no value, a short serial");
    check(has_problem(e.problems, "line 1") && has_problem(e.problems, "unknown setting unknown") &&
                  has_problem(e.problems, "no value") && has_problem(e.problems, "a serial has 16 characters"),
          "each problem names its line or setting");
    check(e.log_path == "/tmp/l" && e.key_paths.empty() && e.ports.empty(), "the good line is still used");
    Config f = Config::parse("");
    check(f.problems.empty() && f.key_paths.empty(), "an empty file");
}

static void test_load_keys() {
    const std::string dir = make_temp_dir("ts_pkcs11_cfg_");
    const std::string s1 = write_key(dir + "/anything.pub");
    const std::string s2 = write_key(dir + "/OTHER.PUB");
    write_file(dir + "/broken.pub", "this is not a key\n");
    write_file(dir + "/notes.txt", "not a key file\n");
    std::ifstream src(dir + "/anything.pub", std::ios::binary);
    std::string same((std::istreambuf_iterator<char>(src)), std::istreambuf_iterator<char>());
    write_file(dir + "/zz_copy.pub", same);
    const std::string lone = dir + "/single.key-file";
    const std::string s3 = write_key(lone);

    Config c;
    c.key_paths = {dir, lone, dir + "/missing"};
    std::vector<std::string> problems;
    std::vector<PublicKeyFile> keys = c.load_keys(problems);
    std::vector<std::string> serials;
    for (const PublicKeyFile &k : keys) {
        serials.push_back(k.serial());
    }
    auto has = [&](const std::string &s) { return std::find(serials.begin(), serials.end(), s) != serials.end(); };
    check(keys.size() == 3 && has(s1) && has(s2) && has(s3),
          "a folder gives every *.pub (any case), a path gives that file, the file name does not matter");
    check(has_problem(problems, "broken.pub"), "a file that is not a key is named");
    check(has_problem(problems, "already known"), "a second file with the same serial is named");
    check(has_problem(problems, "missing: no such file or folder"), "a missing path is named");
    check(!has_problem(problems, "notes.txt"), "other files in the folder are ignored");

    /* keys that are already loaded come first and win */
    Config d;
    d.keys.push_back(PublicKeyFile::load(dir + "/OTHER.PUB"));
    d.key_paths = {dir};
    problems.clear();
    keys = d.load_keys(problems);
    check(!keys.empty() && keys[0].serial() == s2, "a preloaded key is first");

    std::remove((dir + "/anything.pub").c_str());
    std::remove((dir + "/OTHER.PUB").c_str());
    std::remove((dir + "/broken.pub").c_str());
    std::remove((dir + "/notes.txt").c_str());
    std::remove((dir + "/zz_copy.pub").c_str());
    std::remove(lone.c_str());
    std::remove(dir.c_str());
}

/* A device key file or folder that others can read is used anyway, and the log gets a warning with the fix. */
static void test_key_permissions() {
#ifndef _WIN32
    const std::string dir = make_temp_dir("ts_pkcs11_perm_");
    const std::string file = dir + "/device.pub";
    const std::string serial = write_key(file);
    Config c;
    c.key_paths = {dir};
    std::vector<std::string> problems;

    chmod(file.c_str(), 0600);
    chmod(dir.c_str(), 0700);
    std::vector<PublicKeyFile> keys = c.load_keys(problems);
    check(keys.size() == 1 && problems.empty(), "a private file in a private folder gives no warning");

    chmod(file.c_str(), 0644);
    problems.clear();
    keys = c.load_keys(problems);
    check(keys.size() == 1 && keys[0].serial() == serial, "a file that others can read is used anyway");
    check(has_problem(problems, "warning: " + file +
                                        " can be read by other users. The device key file must be private: chmod 600 " +
                                        file),
          "and the log gets the warning with the fix");

    chmod(file.c_str(), 0600);
    chmod(dir.c_str(), 0755);
    problems.clear();
    keys = c.load_keys(problems);
    check(keys.size() == 1 &&
                  has_problem(problems, "warning: the keys folder " + dir + " can be read by other users") &&
                  has_problem(problems, "chmod 700 " + dir) && !has_problem(problems, "chmod 600"),
          "a folder that others can read gets its own warning (chmod 700)");

    Config single;
    single.key_paths = {file};
    problems.clear();
    single.load_keys(problems);
    check(problems.empty(), "a single configured file is not a folder, so no folder warning");

    /* a file that other users can write is refused, with the fix in the log */
    chmod(dir.c_str(), 0700);
    chmod(file.c_str(), 0662);
    problems.clear();
    keys = c.load_keys(problems);
    check(keys.empty() && has_problem(problems, "refused: " + file + " can be written by other users") &&
                  has_problem(problems, "chmod 600 " + file),
          "a device key file that others can write is refused, and the log says why and how to fix it");
    chmod(file.c_str(), 0620);
    problems.clear();
    check(c.load_keys(problems).empty(), "a file that the group can write is refused too");
    chmod(file.c_str(), 0600);

    /* a folder that other users can write is refused, and so is every file in it */
    chmod(dir.c_str(), 0775);
    problems.clear();
    keys = c.load_keys(problems);
    check(keys.empty() && has_problem(problems, "refused: the keys folder " + dir + " can be written by other users") &&
                  has_problem(problems, "chmod 700 " + dir),
          "a keys folder that others can write is refused, and the log says why and how to fix it");
    chmod(dir.c_str(), 0700);

    /* a key file that is named alone is checked with the folder that holds it */
    {
        const std::string loose_dir = make_temp_dir("ts_pkcs11_parent_");
        const std::string lone_key = loose_dir + "/device.pub";
        write_key(lone_key);
        Config alone;
        alone.key_paths = {lone_key};
        problems.clear();
        check(alone.load_keys(problems).size() == 1, "a key file alone in a private folder is used");
        chmod(loose_dir.c_str(), 0775);
        problems.clear();
        check(alone.load_keys(problems).empty() &&
                      has_problem(problems, "refused: the folder " + loose_dir + " of the device key file " + lone_key +
                                                    " can be written by other users"),
              "a key file alone in a folder that others can write is refused, and the reason names the folder");
        chmod(loose_dir.c_str(), 0700);
        std::remove(lone_key.c_str());
        std::remove(loose_dir.c_str());
    }

    /* a link is never followed: not a file in the folder, not a configured file, not the folder */
    const std::string link = dir + "/link.pub";
    const std::string target_dir = make_temp_dir("ts_pkcs11_target_");
    const std::string target = target_dir + "/real.pub";
    write_key(target);
    chmod(target.c_str(), 0600);
    if (symlink(target.c_str(), link.c_str()) != 0) {
        check(false, "symlink");
    }
    problems.clear();
    keys = c.load_keys(problems);
    check(keys.size() == 1 && has_problem(problems, "refused: " + link + " is a symbolic link"),
          "a link to a device key file in the folder is refused, the real file of the folder is still used");
    Config linked;
    linked.key_paths = {link};
    problems.clear();
    check(linked.load_keys(problems).empty() && has_problem(problems, "refused: " + link + " is a symbolic link"),
          "a configured link to a device key file is refused");
    const std::string dirlink = target_dir + "/folder-link";
    if (symlink(dir.c_str(), dirlink.c_str()) != 0) {
        check(false, "symlink");
    }
    Config folder_linked;
    folder_linked.key_paths = {dirlink};
    problems.clear();
    check(folder_linked.load_keys(problems).empty() &&
                  has_problem(problems, "refused: " + dirlink + " is a symbolic link"),
          "a link to the keys folder is refused");
    std::remove(link.c_str());
    std::remove(dirlink.c_str());
    std::remove(target.c_str());
    std::remove(target_dir.c_str());

    /* a FIFO named as a key file must not block the module: the open is non blocking and the type is checked */
    const std::string fifo = dir + "/fifo.pub";
    if (mkfifo(fifo.c_str(), 0600) != 0) {
        check(false, "mkfifo");
    }
    const auto t0 = std::chrono::steady_clock::now();
    const KeyFileRead fr = read_key_file(fifo);
    const long long took =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    check(fr.refused && fr.problem.find("is not a regular file") != std::string::npos && took < 5000,
          "a FIFO as a key file is refused at once and does not block");
    std::remove(fifo.c_str());
    std::remove(file.c_str());
    std::remove(dir.c_str());
#endif
}

static void test_default() {
    const std::string home = make_temp_dir("ts_pkcs11_def_");
    unset_env(branding::kEnvConfigFile);
    unset_env(branding::kEnvKeys);
    unset_env("XDG_CONFIG_HOME");
    set_env("HOME", home);

    Config none = Config::load_default();
    check(none.key_paths.empty() && none.log_path.empty(), "nothing configured gives an empty configuration");

    /* the conf file that the environment names is the only one that is read */
    write_file(home + "/named.conf", "keys = /named\nlog = /named.log\n");
    set_env(branding::kEnvConfigFile, home + "/named.conf");
    Config named = Config::load_default();
    check(named.key_paths.size() == 1 && named.key_paths[0] == "/named" && named.log_path == "/named.log",
          branding::kEnvConfigFile);

#ifndef _WIN32
    /* a configuration file is used only when it is a regular file that nobody else can write. Anything else is not used,
     * and the reason is in the problems (the module logs them). */
    write_file(home + "/loose.conf", "keys = /loose\nlog = /loose.log\n");
    chmod((home + "/loose.conf").c_str(), 0664);
    set_env(branding::kEnvConfigFile, home + "/loose.conf");
    Config loose = Config::load_default();
    check(loose.key_paths.empty() && loose.log_path.empty() &&
                  has_problem(loose.problems, "refused: " + home + "/loose.conf can be written by other users"),
          "a configuration file that others can write is not used, and the reason is named");
    chmod((home + "/loose.conf").c_str(), 0600);
    check(Config::load_default().key_paths.size() == 1, "after chmod it is used");
    const std::string conf_link = home + "/link.conf";
    if (symlink((home + "/named.conf").c_str(), conf_link.c_str()) != 0) {
        check(false, "symlink");
    }
    set_env(branding::kEnvConfigFile, conf_link);
    Config linked = Config::load_default();
    check(linked.key_paths.empty() && has_problem(linked.problems, "refused: " + conf_link + " is a symbolic link"),
          "a configuration file that is a link is not used");
    const std::string conf_fifo = home + "/fifo.conf";
    if (mkfifo(conf_fifo.c_str(), 0600) != 0) {
        check(false, "mkfifo");
    }
    set_env(branding::kEnvConfigFile, conf_fifo);
    const auto t0 = std::chrono::steady_clock::now();
    Config fifo = Config::load_default();
    const long long took =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    check(fifo.key_paths.empty() && has_problem(fifo.problems, "is not a regular file") && took < 5000,
          "a FIFO as the configuration file is refused and does not block");
    /* a configuration file over 64 KiB is refused: it is not a file of a few lines */
    const std::string conf_big = home + "/big.conf";
    write_file(conf_big, "keys = /big\n" + std::string(70000, '#') + "\n");
    set_env(branding::kEnvConfigFile, conf_big);
    Config big = Config::load_default();
    check(big.key_paths.empty() && has_problem(big.problems, "is larger than 65536 bytes"),
          "a configuration file over 64 KiB is not used, and the reason is named");
    std::remove(conf_big.c_str());
    std::remove(conf_link.c_str());
    std::remove(conf_fifo.c_str());
    set_env(branding::kEnvConfigFile, home + "/named.conf");
#endif
    check(owner_is_acceptable(1000, 1000) && owner_is_acceptable(0, 1000) && !owner_is_acceptable(1001, 1000),
          "a file is acceptable when its owner is the user or root, and not when it is another user");

    /* the variable for key files adds to it */
    set_env(branding::kEnvKeys,
#ifdef _WIN32
            std::string("C:\\one;C:\\two")
#else
            std::string("/one:/two::/three")
#endif
    );
    Config plus = Config::load_default();
    /* a setuid or setgid process must not obey its environment: it names neither the conf file nor key folders */
    Config::set_environment_trusted_for_test(0);
    Config ignored = Config::load_default();
    Config::set_environment_trusted_for_test(-1);
    check(ignored.key_paths.empty() && ignored.log_path.empty(),
          "a process with more rights than its user ignores the environment of the configuration");
#ifdef _WIN32
    const size_t expected_paths = 3; /* the file's one and the two of C:\one;C:\two */
#else
    const size_t expected_paths = 4; /* the file's one and the three of /one:/two::/three (the empty part is skipped) */
#endif
    check(plus.key_paths.size() == expected_paths && plus.key_paths[0] == "/named",
          "the variable for key files is added after the file");
#ifndef _WIN32
    check(plus.key_paths[1] == "/one" && plus.key_paths[2] == "/two" && plus.key_paths[3] == "/three",
          "the separator is a colon and empty parts are skipped");
#endif
    unset_env(branding::kEnvKeys);
    unset_env(branding::kEnvConfigFile);

#ifndef _WIN32
    /* the usual places */
    const std::string folder = branding::kConfigFolderUnix;
    check(std::system(("mkdir -p '" + home + "/.config/" + folder + "' '" + home + "/xdg/" + folder + "'").c_str()) ==
                  0,
          "the folders of the configuration file are made");
    make_private(home + "/.config/" + folder); /* the folder of the configuration file must be private */
    make_private(home + "/xdg/" + folder);
    write_file(home + "/.config/" + folder + "/" + branding::kConfigFileName, "keys = /from-home\n");
    Config user = Config::load_default();
    check(user.key_paths.size() == 1 && user.key_paths[0] == "/from-home", "the configuration file in ~/.config");
    write_file(home + "/xdg/" + folder + "/" + branding::kConfigFileName, "keys = /from-xdg\n");
    set_env("XDG_CONFIG_HOME", home + "/xdg");
    Config xdg = Config::load_default();
    check(xdg.key_paths.size() == 1 && xdg.key_paths[0] == "/from-xdg", "XDG_CONFIG_HOME comes first");
    unset_env("XDG_CONFIG_HOME");
    check(std::system(("rm -rf '" + home + "'").c_str()) == 0, "the test folder is removed");
#endif
}

/* A configuration file is used only in a folder that nobody else can write, as a key file is. Somebody who can write the
 * folder could put another file in its place, with another log file, key folder or port. */
static void test_config_folder() {
    const std::string dir = make_temp_dir("ts_pkcs11_cfgdir_");
    const std::string conf = dir + "/" + branding::kConfigFileName;
    const std::string text = "keys = /folder-test\nlog = /folder-test.log\nport 1234abcd5678ef90 = /dev/folder-test\n";
    write_file(conf, text);
    unset_env(branding::kEnvKeys);
    unset_env("XDG_CONFIG_HOME");
    set_env(branding::kEnvConfigFile, conf);
    Config good = Config::load_default();
    check(good.problems.empty() && good.key_paths.size() == 1 && good.log_path == "/folder-test.log" &&
                  good.ports.size() == 1,
          "a configuration file in a private folder is used");
    auto none_applied = [](const Config &c) { return c.key_paths.empty() && c.log_path.empty() && c.ports.empty(); };
#ifndef _WIN32
    chmod(dir.c_str(), 0775);
    Config group = Config::load_default();
    check(none_applied(group) &&
                  has_problem(group.problems, "refused: the folder " + dir + " of the configuration file " + conf +
                                                      " can be written by other users"),
          "a configuration file in a folder that the group can write is not used, and no setting of it is applied");
    chmod(dir.c_str(), 0777);
    check(none_applied(Config::load_default()), "the same for a folder that everybody can write");
    chmod(dir.c_str(), 0700);
    check(Config::load_default().key_paths.size() == 1, "after chmod 700 it is used");

    /* a link in the place of the folder is not followed */
    const std::string other = make_temp_dir("ts_pkcs11_cfglink_");
    const std::string folder_link = other + "/folder-link";
    if (symlink(dir.c_str(), folder_link.c_str()) != 0) {
        check(false, "symlink");
    }
    set_env(branding::kEnvConfigFile, folder_link + "/" + branding::kConfigFileName);
    Config linked = Config::load_default();
    check(none_applied(linked) &&
                  has_problem(linked.problems, "refused: the folder " + folder_link + " of the configuration file"),
          "a configuration file in a folder that is a link is not used");
    std::remove(folder_link.c_str());

    /* the usual place is checked the same way */
    unset_env(branding::kEnvConfigFile);
    const std::string xdg = make_temp_dir("ts_pkcs11_cfgxdg_");
    const std::string xdg_folder = xdg + "/" + branding::kConfigFolderUnix;
    std::filesystem::create_directory(xdg_folder);
    make_private(xdg_folder);
    write_file(xdg_folder + "/" + branding::kConfigFileName, text);
    set_env("XDG_CONFIG_HOME", xdg);
    check(Config::load_default().key_paths.size() == 1, "the file in the folder of XDG_CONFIG_HOME is used");
    chmod(xdg_folder.c_str(), 0775);
    Config xdg_loose = Config::load_default();
    check(none_applied(xdg_loose) && has_problem(xdg_loose.problems, "can be written by other users"),
          "the file in the usual place is not used when its folder can be written by others");
    chmod(xdg_folder.c_str(), 0700);
    unset_env("XDG_CONFIG_HOME");
    remove_tree(xdg);
    remove_tree(other);
#else
    /* the folder gives the group Users the right to add files: somebody else could put a file in its place */
    check(grant_users(dir, FILE_ADD_FILE | FILE_DELETE_CHILD), "the test can change the list of the folder");
    Config loose = Config::load_default();
    check(none_applied(loose) && has_problem(loose.problems, "of the configuration file " + conf) &&
                  has_problem(loose.problems, "can be changed by Everyone, Users or Authenticated Users") &&
                  has_problem(loose.problems, "%USERPROFILE%"),
          "a configuration file in a folder that Users can change is not used, and the hint names a private folder");
#endif
    unset_env(branding::kEnvConfigFile);
    remove_tree(dir);
}

#ifdef _WIN32
/* Who may own a file that the program trusts: the user, Administrators, SYSTEM and TrustedInstaller. Made up SIDs. */
static void test_windows_owner() {
    auto sid = [](const char *text) {
        PSID p = nullptr;
        if (!ConvertStringSidToSidA(text, &p)) {
            p = nullptr;
        }
        return p;
    };
    PSID me = sid("S-1-5-21-1-2-3-1001");
    PSID other = sid("S-1-5-21-1-2-3-1002");
    PSID admins = sid("S-1-5-32-544");
    PSID system = sid("S-1-5-18");
    PSID installer = sid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    PSID users = sid("S-1-5-32-545");
    PSID everyone = sid("S-1-1-0");
    using tectrosigner::detail::owner_sid_is_acceptable;
    check(owner_sid_is_acceptable(me, me), "a file owned by the user is acceptable");
    check(owner_sid_is_acceptable(admins, me), "a file owned by Administrators is acceptable");
    check(owner_sid_is_acceptable(system, me), "a file owned by SYSTEM is acceptable");
    check(owner_sid_is_acceptable(installer, me), "a file owned by TrustedInstaller is acceptable");
    check(!owner_sid_is_acceptable(other, me), "a file owned by another user is not acceptable");
    check(!owner_sid_is_acceptable(users, me), "a file owned by the group Users is not acceptable");
    check(!owner_sid_is_acceptable(everyone, me), "a file owned by Everyone is not acceptable");
    check(!owner_sid_is_acceptable(nullptr, me), "no owner is not acceptable");
    for (PSID p : {me, other, admins, system, installer, users, everyone}) {
        LocalFree(p);
    }
    const std::string made = make_temp_dir("ts_pkcs11_owner_");
    check(tectrosigner::detail::owner_acceptable_of_path(made), "the folder that the test made is owned by the user");
    remove_tree(made);
}
#endif

int main() {
    test_parse();
    test_load_keys();
    test_key_permissions();
    test_default();
    test_config_folder();
#ifdef _WIN32
    test_windows_owner();
#endif
    return summary("pkcs11 configuration");
}
