# Using the library

`libtectrosigner` is a C++17 library. Everything is in the namespace `tectrosigner`. The core has no printing, no prompts and no global state, so it fits into a command-line tool, a service or a PKCS#11 module.

## Parts

| Header | What it has |
|---|---|
| `tectrosigner/bytes.h` | `Bytes` (a vector of bytes) and `ByteView`: a read-only view of bytes with `data()` and `size()` |
| `tectrosigner/public_key_file.h` | `PublicKeyFile`: loads the device key file (`device.pub`) and gives the serial |
| `tectrosigner/product.h` | The USB vendor and product ID, the protocol version and the table of products. The one place that must match the firmware |
| `tectrosigner/discovery.h` | `list_devices()` and `find_port(serial)`: find the serial port of a device, with its firmware version and product |
| `tectrosigner/serial_port.h` | `SerialPort::open(path)`: the port, taken exclusively, closed when the object is destroyed. `set_interrupt_check(f)` makes a wait end with `InterruptedError` within about 100 ms once `f()` returns true |
| `tectrosigner/transport.h` | `Transport`: the byte pipe that a session talks through. `SerialPort` is one. Your tests can use a fake |
| `tectrosigner/device.h` | `Device`: one method for every command of the device |
| `tectrosigner/verify.h` | `compute_mu` and `verify`: check a signature without a device |
| `tectrosigner/secret.h` | `Secret`: bytes that are wiped when the object is destroyed |
| `tectrosigner/status.h` | `Error`, `ErrorKind` and `status_text` |
| `tectrosigner/version.h` | `version()` and the OpenSSL version that the library was built with and runs with, as text |

The parts that only the tests of the library use (the lookup on sample data), and `Session` and `FrameCodec` (the handshake and the encrypted frames under `Device`), are in `src/` and are not installed.

## Using it in your project

Put this repository in a subfolder of your project (or add it as a git submodule) and add it with CMake. OpenSSL 3.5 or later must be found, see [building.md](building.md).

```cmake
cmake_minimum_required(VERSION 3.16)
project(myapp CXX)
set(CMAKE_CXX_STANDARD 17)

set(TECTROSIGNER_BUILD_TESTS OFF)
set(TECTROSIGNER_BUILD_TOOLS OFF)
add_subdirectory(tectrosigner)

add_executable(myapp main.cpp)
target_link_libraries(myapp PRIVATE tectrosigner::tectrosigner)
```

The installed headers need no OpenSSL headers. The target brings the include folder, OpenSSL and the system libraries that it needs. Configure with `-DOPENSSL_ROOT_DIR=...` when OpenSSL is not in a system folder, and with `-DTECTROSIGNER_STATIC_OPENSSL=ON` to link it statically.

## The steps of a program

1. `PublicKeyFile::load("device.pub")` reads the device key file. `key.serial()` is the serial.
2. `find_port(key.serial())` returns a `FindResult`. When its `kind` is `FindResult::Found`, `port` is the serial port. With `FindResult::UnknownModel` the device is a newer model, see "The product and the version" below. Where a system has no lookup, the program passes the port itself.
3. `SerialPort::open(port)` opens the port. `Device::open` drops stale bytes from the line before it starts the session, so no other call is needed.
4. `Device::open(*serial, key)` makes the session. The serial port object must stay alive as long as the device.
5. `login(Role::User, secret)` and the other commands, see below.
6. Let the objects go out of scope, which closes the session and the port.

## The commands of Device

| Method | Needs | Returns |
|---|---|---|
| `info()` | nothing | `DeviceInfo`: serial, firmware, protocol version, `state` (`DeviceState`), `protection` (`Protection`), flags (bit 3 is `kInfoFlagStorageWriteFailed`) |
| `health_status()` | nothing | the status byte of the health test (0 is good). It is returned, not thrown |
| `random_block(source)` | nothing | one block of 16,000 bytes. `source` is `RandomSource::Entropy`, `Noise`, `Noise1` or `Noise2`. A value that is not one of them throws `std::invalid_argument` |
| `random_stream(source, sink)` | nothing | calls `sink(block)` for block after block until it returns `false` |
| `initialize(user_pin, admin_pin, reset_code)` | an Uninitialized device | nothing |
| `login(role, secret)` | | `LoginResult` with `status` (0, 31 wrong, 32 blocked) and `tries_left`. Returned, not thrown |
| `logout()` | | nothing |
| `change_pin(old_pin, new_pin)` | the old user PIN | `LoginResult` |
| `unblock_user_pin(new_pin)` | admin login | nothing |
| `unblock_admin_pin()` | reset login | nothing |
| `factory_reset()` | reset login, or all secrets blocked, or Tampered | nothing |
| `generate_key(slot, label, unix_time)` | admin login | the 2,592-byte signing public key |
| `list_slots()` | user or admin login | 32 `SlotInfo` entries: `slot`, `state` (`SlotState`), `locked`, `algorithm` (`SlotAlgorithm`), `label`, `created_unix_seconds` |
| `public_key(slot)` | user or admin login | the 2,592-byte signing public key |
| `set_slot_label(slot, label)` | admin login | nothing |
| `unlock_slot(slot)` | admin login | the window in seconds |
| `delete_slot(slot)` | admin login, slot unlocked | nothing. A program unlocks the slot and deletes its key in the same session (the unlock ends with the session), as `tsigner delete` does |
| `sign(slot, message, context)` | user login | `SignResult`: the 4,627-byte signature and the signing public key it was checked against. The context string is optional (empty by default, at most 255 bytes) |
| `sign_mu(slot, mu)` | user login | the signature of a 64-byte digest, **not checked**. Use `sign` unless you need this |

A slot is 0 to 31 and a label is at most 32 bytes of UTF-8. A secret is 8 to 64 bytes, anything else throws `std::invalid_argument` before a byte is sent.

`sign()` reads the signing public key of the slot, computes the digest mu of the message (SHAKE-256 over the signing public key, the context string and the message, as FIPS 204 describes for ML-DSA-87, with an empty context unless you give one), has the device sign it and checks the signature with OpenSSL before it returns. **A signature that does not verify is never returned** (it is a `BadSignatureError`, whose kind is `BadSignature`). Compare `result.public_key` with the key you saved when the key was made.

`Device` has one lock, so one object can be used from several threads. Commands then run one after the other.

## The product and the version

The firmware reports its version in two places: `DeviceInfo::firmware_major` and `firmware_minor` (from `Device::info()`, inside a session), and the USB descriptor (`bcdDevice`), which the host reads at discovery, without a session. The two bytes of `bcdDevice` are BCD, two digits for the major and two for the minor (0x0100 is 1.0, 0x0110 is 1.10, 0x0109 is 1.9), while the bytes of `INFO` are plain numbers. A `bcdDevice` that is not BCD is ignored. The rule is:

- the **major** version identifies the product: 1 is TectroSigner PQ, and a future model gets another number,
- the **minor** version is a revision of the same product, so the library accepts any minor of a known major,
- the **protocol version** (`DeviceInfo::protocol_version`, `kProtocolVersion`) is checked separately, for compatibility.

The library keeps one table that maps the major version to the name of the product (`product_name()` in `product.h`), together with the vendor ID, the product ID and the protocol version. They must match the firmware. The name always comes from this table and never from the USB product string. `DeviceInfo::product` and `UsbDevice::product` hold it. `UsbDevice` also has `firmware_known`, `firmware_major` and `firmware_minor`, read from `bcdDevice` on every system (IOKit on macOS, sysfs on Linux, the hardware ID of the device on Windows, and the `release` value of the `umodem` device information on FreeBSD).

A device whose major version is not in the table is refused: `find_port()` returns `FindResult::UnknownModel` before the handshake, and `Device::info()` throws `Error(ErrorKind::UnknownModel)` with the text `this TectroSigner model (firmware 2.0) needs a newer version of tsigner`. Both say that a newer version of the software is needed. When the program gives the port itself, `bcdDevice` is not read, and `info()` is the check.

## Errors

- A status of the device other than 0 is thrown as `Error` with `kind() == ErrorKind::DeviceStatus`. `status()` is the number and `what()` is the text of [status-codes.md](status-codes.md). The two exceptions are `health()` and the commands that check a secret (`login`, `change_pin`), which return the status because the tries left matter.
- `ErrorKind::NoAnswer` means the device sent nothing, for example because the device key file does not belong to it. `Truncated` and `BadFrame` mean the answer was damaged.
- `ErrorKind::UnknownModel` means that the major version of the firmware is not in the table of the library, so the device is a newer model. Use a newer version of the library.
- `ErrorKind::KeyFile` means the file is not the ML-KEM-1024 device key file of a device.
- `ErrorKind::BadSignature` means that the signature of the device did not verify against the signing public key of the slot. `BadSignatureError` is the exception that carries it.
- `CryptoError` (from `status.h`) is a failure inside OpenSSL.
- `IoError` (from `transport.h`) is a failure of the port itself: it cannot be opened, a write failed or the device was unplugged.
- The device ends a session after three damaged messages in a row. `Device` never sends that many, because it opens a new session after the first line error (see Retries below).

All of these derive from `std::runtime_error`.

### Sessions and logins

**A session** starts with a handshake (the HELLO message). The host sends a fresh ML-KEM ciphertext made with the device key file, the device answers with a nonce, and both sides derive the session keys. The session keeps its keys until one of these happens, and then it is over. The device ends it when the port is closed, on a USB bus reset, on USB suspend (for example when the computer sleeps, and a resume restores nothing), when a new handshake arrives, after three bad frames in a row, and on any reset or power loss of the device. Idle time, the power-down of the device after idle and a failed health test do not end a session, so a program can keep one open for hours and needs no keep-alive.

The library cannot see that a session is over. The next command is sent and the device does not answer a frame that it cannot open, so the program sees what any line fault looks like (`Error(NoAnswer)` after `SessionOptions::reply_timeout_ms`, 5 seconds by default, or `Truncated`, `BadFrame` or `IoError`). What happens then depends on the command, see [Retries](#retries):

- A command that is safe to repeat (`info`, `list_slots`, `public_key`, `health_status`, `sign_mu` and `sign`, random data, the three logins) is repeated in a new session by `Device` itself, with no exception. The program sees only a delay and `retry_stats()`: one more retry and one more session. The observer, if there is one, is called. The roles are gone with the old session, see below.
- A command that is never repeated (`generate_key`, `delete_slot`, `set_slot_label`, `unlock_slot`, `initialize`, `change_pin`, `unblock_user_pin`, `unblock_admin_pin`, `factory_reset`) throws the error with a note that the device may have done the work. Check with `list_slots` or `info`. The next command opens a new session first.
- If the port itself is gone (unplugged, or not back after a sleep), every try ends with `IoError` and the text says `after 3 tries`. A new session cannot help then. Destroy the `Device` and the `SerialPort`, find the port again (`find_port`) and open both anew.

A program that comes back from a sleep needs no special code if the port is still there, because the first command opens a new session as above. It must log in again, because nothing is restored.

**A login** belongs to its session. The user login lasts until the session ends. The admin and the reset logins, and the unlock of a slot, end 60 seconds after they were made, even in a session that stays open. The library has no timer and keeps no secret, so it does not know. The device answers a command that needs an expired role with status 36, which is thrown as `Error(DeviceStatus)` with `status() == 36` and the text `not logged in (the role is missing or has expired)`. A delete after the unlock has expired gives status 37 (the slot is locked) if the admin role is still valid, and 36 if it has expired too. Nothing is repeated, and the relogin callback is not called, because it works only after a new session. So a program that does admin work over a longer time logs in again with `login(Role::Admin, ...)` when it gets 36, and does `login`, `unlock_slot` and `delete_slot` one after the other, as `tsigner delete` does.

- A failed login clears that role on the device. `login` returns the status (31 wrong, 32 blocked) and does not throw.
- `logout` and `initialize` clear all roles.
- When a session was lost and a new one was opened, the user and admin roles are gone. A repeated `list_slots`, `public_key` or `sign` gets status 36, and the text adds that a new session was opened after a communication error. With the relogin callback (see [The login after a repeat](#the-login-after-a-repeat)) the library logs in again by itself for these three commands. For every other command, and for the reset role, the program logs in again.

**A failed health test.** The device keeps the failure until it is restarted (unplug and plug in again) and its tests at power-up pass. A status of the device is never repeated, and the relogin callback is not involved, because it works only after a new session. What the program sees depends on the status:

- **Statuses 4 and 10** are found only by the tests at power-up, so they never happen in an open session. No session can be opened: `Device::open`, or a command that needs a new session, throws `Error(DeviceStatus)` at once with that status and the text `the device refused the session: ...`.
- **Statuses 5 to 8** can happen during an open session. The command in which it happens throws `Error(DeviceStatus)` with the status. In that session afterwards:
  - `info`, `health_status`, `logout` and `unlock_slot` still work, and `health_status` returns the specific status as its value. `list_slots` and `public_key` work when the role is already held.
  - `login` does not throw. It returns a `LoginResult` whose `status` is the health status (not 0, 31 or 32) and whose `tries_left` is 0xFF, even with the right secret. No try is counted and nothing waits. `change_pin` returns such a result too.
  - These throw `Error(DeviceStatus)` with the status and change nothing: `sign` (it reads the public key first, which works, and fails at the signature), `generate_key`, `set_slot_label`, `delete_slot` for a slot that holds a key, `unblock_user_pin`, `unblock_admin_pin`, `initialize` and `factory_reset` on a Ready device, and the random data calls (`random_block`, `random_stream`).
  - A new session cannot be opened, as above.
- **Status 11** is never kept by the device. It can appear in one reply, when the failure happens during that command (`Error(DeviceStatus)` with status 11), and later replies carry the specific status 5 to 8.

When this happens, unplug the device, plug it in again, and open the port and a new `Device`.

### Retries

A command can fail on the line: the answer is cut off, does not come or is damaged (`Truncated`, `NoAnswer`, `BadFrame`), or the port fails (`IoError`, but not `PortBusyError`). A plain status byte in place of a reply (the device sends it only for a frame that it did not use) counts as a damaged reply, `BadFrame`, and never as a status of the command. After any of these the old session is never used again, because the device may have used the frame and the same counter must not seal a second message. `Device` then repeats the command by itself, in a new session, in this way:

1. It waits 100 ms.
2. It drops what the device still sends, until the line has been quiet for 300 ms.
3. It waits 100 ms.
4. It opens a new session. This is a new handshake, because the frame counters of the old session are lost.
5. It sends the command again.

It makes 3 tries in all. The last error is thrown with the kind that it had, and its text says `after 3 tries`.

The same three steps (wait, clear the receiver, wait) come before every handshake, also the very first one of a connection. The port can still hold bytes that the device sent in an earlier connection. A handshake that fails is repeated in the same way, with a fresh encapsulation, for the first session and for every new one. If a handshake fails all its 3 tries, the command ends with that error, and the command is not repeated on top of it. A status of the device in answer to the handshake, such as a failed self-test or a wrong protocol version, is thrown at once as `DeviceStatus`.

Only commands that can be repeated without harm are repeated:

- `info`, `list`, `pubkey`, `health`, `sign_mu` (so `sign`) and the random data commands
- the three logins (`login` for the user, admin and reset role)

`generate_key`, `delete_slot`, `set_slot_label`, `unlock_slot`, `initialize`, `change_pin`, `unblock_user_pin`, `unblock_admin_pin` and `factory_reset` are never repeated, because the device may have done the work when the answer was lost. They throw their error with a note that says so and how to check (`list` for a slot, `info` for the state of the device). The next command opens a new session first. A status of the device is never repeated.

**A login that is repeated can use more than one try.** The device counts a try of a secret before it checks it. If the reply to a login with a wrong secret is lost, the repeat is counted again, so one wrong secret can use up to 3 of the 10 tries (the returned `tries_left` shows what is left). A right secret uses no try. A status of the device to a login (wrong, blocked, not initialised, or any other) is returned at once and never repeated.

The library holds the secret only while the `login` call and its repeats run. With the overload that takes a non-const `Secret`, the buffer is wiped right after the success, the status or the last try, and on every error. The call with a `ByteView` leaves the buffer to its owner.

#### The login after a repeat

The library never logs in again by itself and keeps no secret. A login belongs to its session, so after a new session was opened the caller is logged out. A repeated command that needs a role (`list_slots`, `public_key`, `sign_mu`, `sign`) then fails with `DeviceStatus` 36 (not logged in). The text of the error adds that a new session was opened after a communication error and that the caller has to log in again. Log in again and repeat the command.

A `Secret` that you hand to `login(role, secret)` (the overload that takes a non-const `Secret`), to `init` or to `change_pin` is wiped as soon as the command has been sent.

An optional callback can log in again for you. `set_relogin_callback(fn)` takes a function `bool fn(Role role, Secret &secret)`.

- When a new session was opened for `list`, `pubkey` or `sign_mu` (so also `sign`), and the caller had logged in with the user or the admin role, the library calls the function with that role. It uses the user role if both were used.
- If the function puts the secret into `secret` and returns `true`, the library sends that login, wipes the secret as soon as that is over and repeats the command. The login has the same repeats as any login, and the function is asked once. The library keeps nothing.
- The function runs with the lock of the `Device` held and must not call it.
- If it returns `false`, throws, or gives a secret of the wrong length, nothing is sent. You get status 36 and the note, as without a callback.
- If the device refuses the login (a wrong secret uses a try, a blocked one is refused), the command ends with that status and is not repeated.
- Commands that need no role never call it. An empty function removes it.

The program of this page has no callback. `tsigner` sets one when it is run with `-f`. The PKCS#11 module treats status 36 as the end of the login, so `C_Login` works again after it.

#### Counters and settings

- `retry_stats()` returns two numbers since the `Device` object was created: `retries`, how many times a command or a handshake was repeated, and `sessions`, how many sessions were opened. The first session counts, so a device without a failure shows 1. `reset_retry_stats()` sets both to 0. `tsigner` prints them in the output of `info` and, with `-s`, in the statistics line of a download.
- `set_retry_policy(RetryPolicy)` changes the number of tries (`max_tries`, where 1 switches the repeats off) and the waits (`settle_ms`, the 100 ms pauses before and after the receiver is cleared, and `quiet_ms`). `set_retry_observer` takes a function that is called for each repeat. `Device::open` takes the policy and the observer as its fourth and fifth arguments, and both have defaults.

These calls are part of the C++ API. The library has no C interface, and the PKCS#11 module exports only the three functions of the standard.

#### Time limits and stopping

`SessionOptions`, the third argument of `Device::open`, sets the time limits:

| Field | Default | Meaning |
|---|---|---|
| `hello_timeout_ms` | 10000 | The wait for the answer to the handshake that opens a session |
| `reply_timeout_ms` | 5000 | The wait for the first byte of a reply |
| `frame_gap_ms` | 2000 | The longest gap inside a reply. A short gap makes a slow reply look cut off, and every repeat costs a receiver clear and a new session |

The serial port counts a timeout as a gap with no data. It works in tenths of a second, so every value is rounded up to the next tenth. `read` sets it from its own timeout.

To stop a command from a signal handler, set a flag in the handler, give the port `set_interrupt_check` with a function that reads the flag, and catch `InterruptedError`. It is neither an `IoError` nor an `Error`. Nothing repeats the command, and the next command opens a new session. `tsigner` does this for Ctrl-C and SIGTERM.

## Memory that holds a PIN

A PIN or reset code is in the memory of your program while a login runs. `Secret` wipes its buffer when it is destroyed, but a crash can write the memory of the program to a core file before that, and the system can write a page to its swap space.

`tsigner` switches core dumps off when it starts (the limit for core files is set to 0 on macOS, Linux and FreeBSD, and on Linux the process is also marked as not dumpable). The library does not do this, because it is the choice of the application. If your program may hold a PIN, do the same at its start, for example with `setrlimit(RLIMIT_CORE, ...)` and on Linux `prctl(PR_SET_DUMPABLE, 0)`, and consider `mlock` (`VirtualLock` on Windows) for the buffer that holds the PIN, so that it never reaches the swap space. Keep the PIN in a `Secret` and read it without a copy, as the example below does.

## Example: sign a file

The program below opens the device, logs in with the user PIN and signs a file. It is [examples/sign_file.cpp](examples/sign_file.cpp) and is built together with `tsigner`, so it always compiles with the library.

```cpp
/* Signs a file with the key in one slot of a TectroSigner PQ device.
 *
 *   sign_file <device.pub> <slot> <file> <signature file> [port]
 *
 * The user PIN is read from the first line of standard input. A real program should read it from a terminal without
 * echo (see tools/tsigner/terminal.cpp) and never from a command line argument. The signature is checked with
 * OpenSSL against the signing public key of the slot before sign() returns it, so a signature that is written is a valid one. */

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "tectrosigner/device.h"
#include "tectrosigner/discovery.h"
#include "tectrosigner/public_key_file.h"
#include "tectrosigner/secret.h"
#include "tectrosigner/serial_port.h"
#include "tectrosigner/status.h"

using namespace tectrosigner;

static bool read_file(const std::string &path, Bytes &out) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return false;
  }
  out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  return true;
}

/* Reads the first line of standard input into a Secret. It reads with read(2) one byte at a time, so no copy of the PIN
 * stays in the buffer of stdio. Returns the length of the PIN. */
static size_t read_pin(Secret &line) {
  size_t length = 0;
  char c;
#ifdef _WIN32
  while (length < line.size() && _read(0, &c, 1) == 1 && c != '\n') {
#else
  while (length < line.size() && read(0, &c, 1) == 1 && c != '\n') {
#endif
    line.data()[length++] = static_cast<uint8_t>(c);
  }
  if (length > 0 && line.data()[length - 1] == '\r') {
    length--;
  }
  return length;
}

/* Does not replace a target that is a link or is read-only. Writes the bytes to a new temporary file in the folder of the
 * target, writes them to the disk, and renames the file over the target. The name of the temporary file is made by the
 * system and the file is created new, so a link that somebody planted cannot be followed. A failed step removes the
 * temporary file and leaves the old target as it was. */
static bool write_file(const std::string &path, const Bytes &data) {
#ifdef _WIN32
  const DWORD attributes = GetFileAttributesA(path.c_str());
  if (attributes != INVALID_FILE_ATTRIBUTES &&
      (attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_READONLY)) != 0) {
    return false; /* an existing target that is a link or read-only is not replaced */
  }
  const std::string temp = path + ".tmp" + std::to_string(GetCurrentProcessId());
  HANDLE file = CreateFileA(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    return false;
  }
  DWORD written = 0;
  bool ok = WriteFile(file, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) && written == data.size();
  ok = ok && FlushFileBuffers(file);
  ok = CloseHandle(file) && ok;
  ok = ok && MoveFileExA(temp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING);
  if (!ok) {
    DeleteFileA(temp.c_str());
  }
  return ok;
#else
  struct stat existing;
  if (lstat(path.c_str(), &existing) == 0 && (S_ISLNK(existing.st_mode) || access(path.c_str(), W_OK) != 0)) {
    return false; /* an existing target that is a link or read-only is not replaced */
  }
  std::string temp = path + ".XXXXXX"; /* the folder of the target, and a name that does not exist yet */
  const int fd = mkstemp(&temp[0]);
  if (fd < 0) {
    return false;
  }
  size_t done = 0;
  bool ok = true;
  while (ok && done < data.size()) {
    const ssize_t n = write(fd, data.data() + done, data.size() - done);
    ok = n > 0;
    done += ok ? static_cast<size_t>(n) : 0;
  }
  ok = ok && fsync(fd) == 0;
  ok = close(fd) == 0 && ok;
  ok = ok && rename(temp.c_str(), path.c_str()) == 0;
  if (!ok) {
    unlink(temp.c_str());
  }
  return ok;
#endif
}

int main(int argc, char **argv) {
  if (argc < 5 || argc > 6) {
    std::fprintf(stderr, "usage: %s <device.pub> <slot> <file> <signature file> [port]\n", argv[0]);
    return 2;
  }
  const int slot = std::atoi(argv[2]);
  if (slot < 0 || slot >= kSlotCount) {
    std::fprintf(stderr, "the slot is a number from 0 to %d\n", kSlotCount - 1);
    return 2;
  }

  try {
    /* 1. The device key file. It also gives the serial. */
    const PublicKeyFile key = PublicKeyFile::load(argv[1]);

    /* 2. The serial port. Without a port the device is looked up by its serial (a system without a lookup needs the port here). */
    std::string port = argc == 6 ? argv[5] : "";
    if (port.empty()) {
      const FindResult found = find_port(key.serial());
      if (found.kind != FindResult::Found) {
        std::fprintf(stderr, "%s\n", found.message.c_str());
        return 1;
      }
      port = found.port;
    }
    std::unique_ptr<SerialPort> serial = SerialPort::open(port);

    /* 3. The session: the handshake with the device, then every command is encrypted. */
    std::unique_ptr<Device> device = Device::open(*serial, key);

    /* 4. The user PIN. Secret wipes its memory when it goes out of scope. */
    Secret typed(kSecretMaxBytes + 1); /* a Secret is wiped when it is destroyed, so no copy of the PIN stays behind */
    const size_t length = read_pin(typed);
    const Secret pin{ByteView(typed.data(), length)};
    typed.wipe();
    const LoginResult login = device->login(Role::User, pin);
    if (login.status == 31) {
      std::fprintf(stderr, "wrong user PIN, %d %s left\n", login.tries_left, login.tries_left == 1 ? "try" : "tries");
      return 1;
    }
    if (login.status == 32) {
      std::fprintf(stderr, "the user PIN is blocked\n");
      return 1;
    }
    if (!login.ok()) {
      std::fprintf(stderr, "login refused: status %d (%s)\n", login.status, status_text(login.status));
      return 1;
    }

    /* 5. Sign. */
    Bytes message;
    if (!read_file(argv[3], message)) {
      std::fprintf(stderr, "cannot read %s\n", argv[3]);
      return 1;
    }
    const SignResult result = device->sign(slot, message);

    if (!write_file(argv[4], result.signature)) {
      std::fprintf(stderr, "cannot write %s\n", argv[4]);
      return 1;
    }
    std::printf("signature of %zu bytes written to %s\n", result.signature.size(), argv[4]);
    device->logout();
    return 0;
  } catch (const Error &e) {
    if (e.kind() == ErrorKind::DeviceStatus) {
      std::fprintf(stderr, "the device refused: status %d (%s)\n", e.status(), e.what());
    } else {
      std::fprintf(stderr, "error: %s\n", e.what());
    }
  } catch (const std::exception &e) {
    std::fprintf(stderr, "error: %s\n", e.what());
  }
  return 1;
}
```

Run it with the user PIN on standard input:

```
chmod 600 pin.txt
build/sign_file device.pub 3 report.pdf report.sig < pin.txt
signature of 4627 bytes written to report.sig
```

Anyone can check the result without a device:

```cpp
#include "tectrosigner/verify.h"

bool ok = tectrosigner::verify(public_key /* 2592 bytes */, message, signature /* 4627 bytes */);
bool ok_ctx = tectrosigner::verify(public_key, message, signature, context); /* a signature made with a context string */
```

`MuHasher` makes the same digest in parts, without keeping the message and without a limit on its size (`update()` for every part, `finish()` once), and `verify_mu(public_key, mu, signature)` checks a signature against a digest that is made already. The PKCS#11 module uses them for its multi part operations.

The library works in its own OpenSSL context, with the default provider only. It does not use the providers or the configuration of the program that loads it, so it also works inside a program whose OpenSSL has other providers (a PKCS#11 provider for example).

The context string is the one of FIPS 204 (at most 255 bytes, a longer one throws `std::invalid_argument`). The device signs a digest (`compute_mu(public_key, message, context)`) and does not look at how it was made, so the host chooses the context. A signature that was made with a context verifies only with that context. `tsigner` uses the empty context.

or with `tsigner verify release.pub report.pdf report.sig`.

## Verifying signatures in Java

Java 24 and later has ML-DSA built in ([JEP 497](https://openjdk.org/jeps/497)), so a Java program can check a TectroSigner signature without the device and without this library. The signing public key file of `tsigner` holds the 2,592 raw bytes of the key. Java wants an X.509 `SubjectPublicKeyInfo`, so the program puts the 22-byte DER header of an ML-DSA-87 key (the object identifier 2.16.840.1.101.3.4.3.19) in front of the bytes. The signature is the 4,627 bytes that `tsigner sign -o` writes, made with an empty context, which is what `Signature.getInstance("ML-DSA")` checks.

```java
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.HexFormat;

/** Verifies a signature of tsigner. Usage: java VerifySignature.java release.pub report.pdf report.sig */
public class VerifySignature {
    // The DER header of an X.509 SubjectPublicKeyInfo for ML-DSA-87 (OID 2.16.840.1.101.3.4.3.19). The signing public
    // key file of tsigner holds the 2,592 bytes of the key only, so the header goes in front of them.
    private static final byte[] SPKI_HEADER = HexFormat.of().parseHex("30820a32300b060960864801650304031303820a2100");

    public static void main(String[] args) throws Exception {
        byte[] rawKey = Files.readAllBytes(Path.of(args[0]));
        byte[] message = Files.readAllBytes(Path.of(args[1]));
        byte[] signature = Files.readAllBytes(Path.of(args[2]));
        if (rawKey.length != 2592 || signature.length != 4627) {
            System.out.println("NOT VALID: the key must be 2592 bytes and the signature 4627 bytes");
            System.exit(1);
        }

        byte[] der = new byte[SPKI_HEADER.length + rawKey.length];
        System.arraycopy(SPKI_HEADER, 0, der, 0, SPKI_HEADER.length);
        System.arraycopy(rawKey, 0, der, SPKI_HEADER.length, rawKey.length);
        PublicKey key = KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(der));

        Signature verifier = Signature.getInstance("ML-DSA");
        verifier.initVerify(key);
        verifier.update(message);
        boolean valid = verifier.verify(signature);
        System.out.println(valid ? "VALID: ML-DSA-87 signature verified" : "NOT VALID");
        System.exit(valid ? 0 : 1);
    }
}
```

Run it with a JDK 24 or later, with the files of the example of `tsigner sign`:

```
java VerifySignature.java release.pub report.pdf report.sig
VALID: ML-DSA-87 signature verified
```

It prints `NOT VALID` and exits with 1 when the file was changed. The program was run with OpenJDK 27.0.1.1, against a signature that `tsigner`'s library made on a fake device (`tsigner verify` accepted the same files). JDK 24 and 25 were not tried.

## Testing without a device

`Device` talks through the `Transport` interface (`read`, `write` and `discard_input`). A test of your own can implement it in memory. The tests of this repository do that with a complete model of the device, see `tests/fake_device.h`.
