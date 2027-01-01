/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

/* The checks of the device key file and of the folder that holds it. The file must be private, because nobody can open a
 * session with the device without it. A file that other users can write, a symbolic link and a file that is not a
 * regular file are refused, because the key could be replaced or the check and the open could meet two different files.
 * A file that other users can read only gets a warning. The tool and the module call it, the library does not. This
 * header is not installed. */

#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>

#include <aclapi.h>
#include <sddl.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstring>
#endif

namespace tectrosigner {

/** The result of reading a device key file with the checks. */
struct KeyFileRead {
    std::string pem;                   /* the text of the file, read through the handle that was checked */
    std::vector<std::string> warnings; /* the file is used anyway */
    std::string problem;               /* not empty when the file cannot be used, and why */
    bool refused = false;              /* the problem is a refusal for safety, not a missing or unreadable file */
};

/** The result of checking the folder with the device key files. */
struct KeysFolderCheck {
    std::vector<std::string> warnings;
    std::string refusal; /* not empty when the folder must not be used, and why */
};

/** The largest device key file that is read (the PEM text of a 1,568 byte key is about 2,200 bytes). */
constexpr size_t kMaxKeyFileBytes = 65536;

/** What a file that the program reads must be: a regular file that is not a link, owned by the user or by root, and not
 * writable by anybody else. */
struct FileRules {
    const char *what;      /* how the messages call the file, for example "device key file" */
    const char *chmod_fix; /* the mode that the fix names, for example "600" */
    size_t max_bytes;      /* a larger file is refused */
    bool warn_readable;    /* a warning when group or others can read it */
};

/** True when the owner of a file is acceptable: the user who runs the program, or root. */
inline bool owner_is_acceptable(unsigned owner, unsigned user) {
    return owner == user || owner == 0;
}

#ifdef _WIN32

namespace detail {

/* True when the ACL gives one of the rights in mask to the well known group (Everyone, Users or Authenticated Users). */
inline bool acl_grants_to(PACL dacl, WELL_KNOWN_SID_TYPE type, DWORD mask) {
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof sid;
    if (!CreateWellKnownSid(type, nullptr, sid, &size)) {
        return false;
    }
    for (DWORD i = 0; i < dacl->AceCount; i++) {
        void *ace = nullptr;
        if (!GetAce(dacl, i, &ace)) {
            continue;
        }
        ACE_HEADER *header = static_cast<ACE_HEADER *>(ace);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            continue;
        }
        ACCESS_ALLOWED_ACE *allowed = static_cast<ACCESS_ALLOWED_ACE *>(ace);
        if ((allowed->Mask & mask) != 0 && EqualSid(reinterpret_cast<PSID>(&allowed->SidStart), sid)) {
            return true;
        }
    }
    return false;
}

constexpr DWORD kReadRights = FILE_READ_DATA | GENERIC_READ | GENERIC_ALL;
/* DELETE and FILE_DELETE_CHILD: whoever can delete a file, or delete in its folder, can put another file in its place. */
constexpr DWORD kWriteRights = FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL | WRITE_DAC |
                               WRITE_OWNER | DELETE | FILE_DELETE_CHILD;

/* What a DACL gives to everybody: reads (bit 1) and writes (bit 2). No DACL means everybody has everything. */
inline int rights_of_dacl(PACL dacl) {
    if (!dacl) {
        return 3;
    }
    int rights = 0;
    const WELL_KNOWN_SID_TYPE groups[] = {WinWorldSid, WinBuiltinUsersSid, WinAuthenticatedUserSid};
    for (WELL_KNOWN_SID_TYPE g : groups) {
        rights |= acl_grants_to(dacl, g, kReadRights) ? 1 : 0;
        rights |= acl_grants_to(dacl, g, kWriteRights) ? 2 : 0;
    }
    return rights;
}

/* The SID of the user who runs the program. The buffer holds it. Null when it cannot be found. */
inline PSID current_user_sid(std::vector<BYTE> &buffer) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return nullptr;
    }
    DWORD n = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &n);
    buffer.assign(n > 0 ? n : 1, 0);
    const bool got = n > 0 && GetTokenInformation(token, TokenUser, buffer.data(), n, &n) != 0;
    CloseHandle(token);
    return got ? reinterpret_cast<TOKEN_USER *>(buffer.data())->User.Sid : nullptr;
}

/* True when the owner of a file or folder is acceptable: the user, the group Administrators, SYSTEM or TrustedInstaller.
 * The owner of a file can change who may use it, so a file of another user is not trusted even when its list looks
 * right. The same rule as "you or root" on the other systems. The user is a parameter, so that a test can name one. */
inline bool owner_sid_is_acceptable(PSID owner, PSID user) {
    if (!owner || !IsValidSid(owner)) {
        return false;
    }
    if (user && IsValidSid(user) && EqualSid(owner, user)) {
        return true;
    }
    const WELL_KNOWN_SID_TYPE trusted[] = {WinBuiltinAdministratorsSid, WinLocalSystemSid};
    for (WELL_KNOWN_SID_TYPE t : trusted) {
        BYTE sid[SECURITY_MAX_SID_SIZE];
        DWORD size = sizeof sid;
        if (CreateWellKnownSid(t, nullptr, sid, &size) && EqualSid(owner, sid)) {
            return true;
        }
    }
    PSID installer = nullptr;
    if (ConvertStringSidToSidA("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &installer)) {
        const bool same = EqualSid(owner, installer) != 0;
        LocalFree(installer);
        return same;
    }
    return false;
}

inline bool owner_is_acceptable_sid(PSID owner) {
    std::vector<BYTE> buffer;
    return owner_sid_is_acceptable(owner, current_user_sid(buffer));
}

/* True when the owner of an open file or folder is acceptable. A owner that cannot be read is not acceptable. */
inline bool owner_acceptable_of_handle(HANDLE h) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PSID owner = nullptr;
    if (GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr,
                        &descriptor) != ERROR_SUCCESS) {
        return false;
    }
    const bool ok = owner_is_acceptable_sid(owner);
    if (descriptor) {
        LocalFree(descriptor);
    }
    return ok;
}

/* The same for a path. */
inline bool owner_acceptable_of_path(const std::string &path) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PSID owner = nullptr;
    if (GetNamedSecurityInfoA(path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr,
                              nullptr, &descriptor) != ERROR_SUCCESS) {
        return false;
    }
    const bool ok = owner_is_acceptable_sid(owner);
    if (descriptor) {
        LocalFree(descriptor);
    }
    return ok;
}

/* Security attributes for a new file that only the user can use (full control for the user, nothing inherited). */
struct PrivateAttributes {
    std::vector<BYTE> user_buffer;
    PACL acl = nullptr;
    SECURITY_DESCRIPTOR descriptor;
    SECURITY_ATTRIBUTES attributes;
    bool ok = false;

    PrivateAttributes() {
        ZeroMemory(&descriptor, sizeof descriptor);
        ZeroMemory(&attributes, sizeof attributes);
        PSID sid = current_user_sid(user_buffer);
        if (!sid) {
            return;
        }
        EXPLICIT_ACCESSW access;
        ZeroMemory(&access, sizeof access);
        access.grfAccessPermissions = GENERIC_ALL;
        access.grfAccessMode = SET_ACCESS;
        access.grfInheritance = NO_INHERITANCE;
        access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        access.Trustee.TrusteeType = TRUSTEE_IS_USER;
        access.Trustee.ptstrName = reinterpret_cast<LPWSTR>(sid);
        if (SetEntriesInAclW(1, &access, nullptr, &acl) != ERROR_SUCCESS) {
            return;
        }
        if (!InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) ||
            !SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE)) {
            return;
        }
        attributes.nLength = sizeof attributes;
        attributes.lpSecurityDescriptor = &descriptor;
        attributes.bInheritHandle = FALSE;
        ok = true;
    }

    PrivateAttributes(const PrivateAttributes &) = delete;
    PrivateAttributes &operator=(const PrivateAttributes &) = delete;

    ~PrivateAttributes() {
        if (acl) {
            LocalFree(acl);
        }
    }
};

/* What the ACL of a file or folder gives to everybody, looked up by path. */
inline int world_rights(const std::string &path) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PACL dacl = nullptr;
    if (GetNamedSecurityInfoA(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr,
                              &descriptor) != ERROR_SUCCESS) {
        return 0;
    }
    const int rights = rights_of_dacl(dacl);
    if (descriptor) {
        LocalFree(descriptor);
    }
    return rights;
}

/* What the ACL of an open file gives to everybody. The handle needs READ_CONTROL. */
inline int world_rights_of_handle(HANDLE h) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PACL dacl = nullptr;
    if (GetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr, &descriptor) !=
        ERROR_SUCCESS) {
        return 0;
    }
    const int rights = rights_of_dacl(dacl);
    if (descriptor) {
        LocalFree(descriptor);
    }
    return rights;
}

/* The path as UTF-16 in the code page that the narrow file functions use. */
inline std::wstring to_wide(const std::string &path) {
    if (path.empty()) {
        return std::wstring();
    }
    const int n = MultiByteToWideChar(CP_ACP, 0, path.data(), static_cast<int>(path.size()), nullptr, 0);
    if (n <= 0) {
        return std::wstring();
    }
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_ACP, 0, path.data(), static_cast<int>(path.size()), &w[0], n);
    return w;
}

/* The text of the warning for a key file that everybody can read. */
inline std::vector<std::string> readable_warning(const std::string &path, int rights) {
    std::vector<std::string> out;
    if ((rights & 1) != 0) {
        out.push_back(
                "warning: " + path +
                " can be read by Everyone, Users or Authenticated Users. The device key file must be private: icacls \"" +
                path + "\" /inheritance:r /grant:r \"%USERNAME%:R\"");
    }
    return out;
}

/* The fix for a folder that others can change: the private folder of the user, or the same folder made private. */
inline std::string folder_fix(const std::string &folder) {
    return ". Keep the file in a folder under %USERPROFILE%, which is private by default, or make this folder private: "
           "icacls \"" +
           folder + "\" /inheritance:r /grant:r \"%USERNAME%:(OI)(CI)F\"";
}

inline bool is_directory(const std::string &path) {
    const DWORD a = GetFileAttributesA(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

inline bool is_reparse_point(const std::string &path) {
    const DWORD a = GetFileAttributesA(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

}  // namespace detail

/** The warnings for a device key file, empty when it is private. */
inline std::vector<std::string> key_file_warnings(const std::string &path) {
    return detail::readable_warning(path, detail::world_rights(path));
}

/** Opens a file without following a link, checks the very handle that was opened (a regular file, who can change it,
 * the size) and reads it from that handle. */
inline KeyFileRead read_checked_file(const std::string &path, const FileRules &rules) {
    KeyFileRead r;
    const std::string what = rules.what;
    const std::wstring wide = detail::to_wide(path);
    /* FILE_SHARE_READ only: nobody can write the file while it is open. FILE_FLAG_OPEN_REPARSE_POINT: a link is opened
     * itself and not followed, and found below. */
    const HANDLE h = wide.empty() ? INVALID_HANDLE_VALUE
                                  : CreateFileW(wide.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND || wide.empty()) {
            r.problem = "cannot read " + path;
        } else if (e == ERROR_ACCESS_DENIED && detail::is_directory(path)) {
            r.problem = "refused: " + path + " is not a regular file";
            r.refused = true;
        } else {
            r.problem = "cannot read " + path + ": error " + std::to_string(e);
        }
        return r;
    }

    struct Closer {
        HANDLE h;

        ~Closer() { CloseHandle(h); }
    } closer{h};

    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info)) {
        r.problem = "cannot read " + path + ": error " + std::to_string(GetLastError());
        return r;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        r.problem = "refused: " + path + " is a link. The " + what + " must be the file itself, links are not followed";
        r.refused = true;
        return r;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 || GetFileType(h) != FILE_TYPE_DISK) {
        r.problem = "refused: " + path + " is not a regular file";
        r.refused = true;
        return r;
    }
    if (!detail::owner_acceptable_of_handle(h)) {
        r.problem = "refused: " + path + " is owned by another user, so its owner could have changed it. The " + what +
                    " must be owned by you or by Administrators. Copy it to a folder that you made under "
                    "%USERPROFILE%, the copy is owned by you";
        r.refused = true;
        return r;
    }
    const int rights = detail::world_rights_of_handle(h);
    if ((rights & 2) != 0) {
        r.problem = "refused: " + path +
                    " can be changed by Everyone, Users or Authenticated Users, so it could be replaced. The " + what +
                    " must not be writable by others: icacls \"" + path + "\" /inheritance:r /grant:r \"%USERNAME%:R\"";
        r.refused = true;
        return r;
    }
    const unsigned long long size = (static_cast<unsigned long long>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    if (size > rules.max_bytes) {
        r.problem = path + " is larger than " + std::to_string(rules.max_bytes) + " bytes, it is not a " + what;
        return r;
    }
    char buf[4096];
    for (;;) {
        DWORD n = 0;
        if (!ReadFile(h, buf, sizeof buf, &n, nullptr)) {
            r.problem = "cannot read " + path + ": error " + std::to_string(GetLastError());
            r.pem.clear();
            return r;
        }
        if (n == 0) {
            break;
        }
        r.pem.append(buf, n);
        if (r.pem.size() > rules.max_bytes) { /* the file grew while it was read */
            r.problem = path + " is larger than " + std::to_string(rules.max_bytes) + " bytes, it is not a " + what;
            r.pem.clear();
            return r;
        }
    }
    if (rules.warn_readable) {
        r.warnings = detail::readable_warning(path, rights);
    }
    return r;
}

/** Reads a device key file with the checks. */
inline KeyFileRead read_key_file(const std::string &path) {
    return read_checked_file(path, FileRules{"device key file", "600", kMaxKeyFileBytes, true});
}

/** Checks the folder that holds a file that was named alone (a device key file, or another file that is named by what).
 * Returns the reason, empty when it is good. */
inline std::string check_parent_folder(const std::string &path, const char *what = "device key file") {
    std::string parent = ".";
    const size_t slash = path.find_last_of("/\\");
    if (slash != std::string::npos) {
        parent = slash == 0 ? path.substr(0, 1) : path.substr(0, slash);
    }
    if (detail::is_reparse_point(parent)) {
        return "refused: the folder " + parent + " of the " + what + " " + path +
               " is a link. Links are not followed, use the folder itself";
    }
    if (!detail::owner_acceptable_of_path(parent)) {
        return "refused: the folder " + parent + " of the " + what + " " + path +
               " is owned by another user, so the file could be replaced. Keep the file in a folder that you made "
               "under %USERPROFILE%";
    }
    if ((detail::world_rights(parent) & 2) != 0) {
        return "refused: the folder " + parent + " of the " + what + " " + path +
               " can be changed by Everyone, Users or Authenticated Users, so the file could be replaced" +
               detail::folder_fix(parent);
    }
    return "";
}

/** The warning for the folder with the device key files. There is none on Windows. */
inline std::vector<std::string> keys_folder_warnings(const std::string &) {
    return {};
}

/** Checks the folder with the device key files. */
inline KeysFolderCheck check_keys_folder(const std::string &folder) {
    KeysFolderCheck c;
    if (detail::is_reparse_point(folder)) {
        c.refusal = "refused: the keys folder " + folder + " is a link. Links are not followed, use the folder itself";
    } else if (!detail::owner_acceptable_of_path(folder)) {
        c.refusal = "refused: the keys folder " + folder +
                    " is owned by another user, so the device key files in it could be replaced. Make a keys folder "
                    "of your own under %USERPROFILE% and copy the files there";
    } else if ((detail::world_rights(folder) & 2) != 0) {
        c.refusal = "refused: the keys folder " + folder +
                    " can be changed by Everyone, Users or Authenticated Users, so the device key files in it could be "
                    "replaced" +
                    detail::folder_fix(folder);
    }
    return c;
}

#else

namespace detail {

/* The warnings that the owner and the mode of an open file give. */
inline std::vector<std::string> warnings_from_stat(const std::string &path, const struct stat &st) {
    std::vector<std::string> out;
    if ((st.st_mode & (S_IRGRP | S_IROTH)) != 0) {
        out.push_back("warning: " + path +
                      " can be read by other users. The device key file must be private: chmod 600 " + path);
    }
    return out;
}

}  // namespace detail

/** The warnings for a device key file, empty when it is private (and nothing when it cannot be looked at). */
inline std::vector<std::string> key_file_warnings(const std::string &path) {
    struct stat st;
    if (stat(path.c_str(), &st) != 0) {
        return {};
    }
    return detail::warnings_from_stat(path, st);
}

/** Opens a file without following a link, checks the very file that was opened (a regular file, the owner, who can write
 * it) and reads it. The open does not wait for a FIFO. */
inline KeyFileRead read_checked_file(const std::string &path, const FileRules &rules) {
    KeyFileRead r;
    const std::string what = rules.what;
    /* O_NONBLOCK: a FIFO that is named as the file would block the open until somebody writes to it. The type is checked
     * on the open file below, and the flag is cleared again for a regular file. */
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (fd < 0) {
        if (errno == ELOOP || errno == EMLINK) { /* EMLINK is what FreeBSD says for a link */
            r.problem = "refused: " + path + " is a symbolic link. The " + what +
                        " must be the file itself, links are not followed";
            r.refused = true;
        } else {
            r.problem = "cannot read " + path + (errno == ENOENT ? "" : std::string(": ") + std::strerror(errno));
        }
        return r;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        r.problem = "cannot read " + path + ": " + std::strerror(errno);
        ::close(fd);
        return r;
    }
    if (!S_ISREG(st.st_mode)) {
        r.problem = "refused: " + path + " is not a regular file";
        r.refused = true;
        ::close(fd);
        return r;
    }
    if (!owner_is_acceptable(static_cast<unsigned>(st.st_uid), static_cast<unsigned>(geteuid()))) {
        r.problem = "refused: " + path + " is owned by another user (user id " + std::to_string(st.st_uid) + "). The " +
                    what + " must be owned by you or by root: chown $USER " + path;
        r.refused = true;
        ::close(fd);
        return r;
    }
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        r.problem = "refused: " + path + " can be written by other users, so it could be replaced. The " + what +
                    " must not be writable by others: chmod " + rules.chmod_fix + " " + path;
        r.refused = true;
        ::close(fd);
        return r;
    }
    const int flags = fcntl(fd, F_GETFL);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    }
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            r.problem = "cannot read " + path + ": " + std::strerror(errno);
            r.pem.clear();
            break;
        }
        if (n == 0) {
            break;
        }
        r.pem.append(buf, static_cast<size_t>(n));
        if (r.pem.size() > rules.max_bytes) {
            r.problem = path + " is larger than " + std::to_string(rules.max_bytes) + " bytes, it is not a " + what;
            r.pem.clear();
            break;
        }
    }
    ::close(fd);
    if (r.problem.empty() && rules.warn_readable) {
        r.warnings = detail::warnings_from_stat(path, st);
    }
    return r;
}

/** Reads a device key file with the checks. */
inline KeyFileRead read_key_file(const std::string &path) {
    return read_checked_file(path, FileRules{"device key file", "600", kMaxKeyFileBytes, true});
}

/** Checks the folder that holds a device key file that was named alone: it is not a link and others cannot write in it,
 * so the file cannot be replaced. (A keys folder is checked by check_keys_folder.) Returns the reason, empty when it is
 * good. */
inline std::string check_parent_folder(const std::string &path, const char *what = "device key file") {
    std::string parent = ".";
    const size_t slash = path.rfind('/');
    if (slash != std::string::npos) {
        parent = slash == 0 ? "/" : path.substr(0, slash);
    }
    struct stat st;
    if (lstat(parent.c_str(), &st) != 0) {
        return "";
    }
    if (S_ISLNK(st.st_mode)) {
        return "refused: the folder " + parent + " of the " + what + " " + path +
               " is a symbolic link. Links are not followed, use the folder itself";
    }
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return "refused: the folder " + parent + " of the " + what + " " + path +
               " can be written by other users, so the file could be replaced: chmod 700 " + parent;
    }
    return "";
}

/** The warnings for the folder with the device key files. */
inline std::vector<std::string> keys_folder_warnings(const std::string &folder) {
    std::vector<std::string> out;
    struct stat st;
    if (stat(folder.c_str(), &st) != 0) {
        return out;
    }
    if ((st.st_mode & (S_IRGRP | S_IROTH)) != 0) {
        out.push_back("warning: the keys folder " + folder +
                      " can be read by other users. The device key files in it must be private: chmod 700 " + folder);
    }
    return out;
}

/** Checks the folder with the device key files: it is refused when it is a link or when other users can write in it. */
inline KeysFolderCheck check_keys_folder(const std::string &folder) {
    KeysFolderCheck c;
    struct stat st;
    if (lstat(folder.c_str(), &st) != 0) {
        return c;
    }
    if (S_ISLNK(st.st_mode)) {
        c.refusal = "refused: the keys folder " + folder +
                    " is a symbolic link. Links are not followed, use the folder itself";
        return c;
    }
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        c.refusal = "refused: the keys folder " + folder +
                    " can be written by other users, so the device key files in it could be replaced: chmod 700 " +
                    folder;
        return c;
    }
    c.warnings = keys_folder_warnings(folder);
    return c;
}

#endif

}  // namespace tectrosigner
