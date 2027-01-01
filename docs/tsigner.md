# tsigner

```
tsigner [options] <device.pub> <command> [arguments]
tsigner -l
tsigner verify <signing public key> <file> <signature>
```

`device.pub` is the device key file, see [device-key-file.md](device-key-file.md). **Keep it private.** Nobody but the owner of the device should have it, because without it nobody can open a session with the device: a stolen device alone cannot even be tried. The signing public keys that `keygen -o` and `pubkey -o` write are different: you share those so that others can verify your signatures. Run `tsigner` without arguments to get the usage text.

The examples on this page use the serial `1234abcd5678ef90` and the port `/dev/cu.usbmodem2101`. Yours will differ. Keys, hashes and times in the examples are made up.

## Options

An option comes before the device key file. Options with a value can be written as `-o file` or `-ofile`, and flags can be joined, for example `-qy`.

| Option | Meaning |
|---|---|
| `-l` | List the TectroSigner PQ devices on USB (serial and port) and exit. Needs no device key file |
| `-p <port>` | The serial port, for example `/dev/cuaU0` on FreeBSD or `COM5` on Windows. Without it the device is looked up by its USB vendor ID, product ID and the serial of the device key file, and `-p` skips that lookup. macOS names the port after the USB location, not after the serial. Linux finds `/dev/ttyACM*` through sysfs, FreeBSD reads the devices of the `umodem` driver (`/dev/cuaU0`) and Windows finds the COM port through SetupAPI |
| `-o <file>` | Write the data of the command to a file: random data, a signing public key or a signature. `-o /dev/stdout` writes it to standard output, and then every message goes to standard error |
| `-n <count>` | Number of 16,000-byte blocks of random data (default 1) |
| `-b <bytes>` | An exact number of bytes of random data. `K`, `M`, `G` and `T` are powers of 1024, so `-b 1M` is 1,048,576 bytes and `-b 1000000` is 1,000,000. Not together with `-n` |
| `-f <file>` | Read the secrets from a file instead of the terminal, see [secrets-and-roles.md](secrets-and-roles.md). `-f -` reads standard input |
| `-y` | Do not ask for confirmation (for `delete` and `factory-reset`) |
| `-A` | Use the admin PIN for `list` and `pubkey` (they take the user PIN by default) |
| `-s` | Statistics. With `-o`, `entropy`, `noise`, `noise1` and `noise2` end with one line: the bytes written, the file, the download speed, the retries and the sessions. Not with `stream` |
| `-q` | Quiet. Print nothing on standard output, errors still go to standard error. The exit code tells the result. A command that asks a question needs `-y` or `-f` |
| `-V` | Show how this program was made (system, OpenSSL, library version) and exit |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The command worked |
| 1 | The command failed. The reason is printed on standard error |
| 130 | The program was stopped with Ctrl-C (or SIGTERM) before it was done, for example a download that was not finished. `stream` ends with 0 on Ctrl-C, because that is how a stream ends |
| 2 | The command line is wrong (an unknown option or command, a missing argument, a slot outside 0 to 31, `stream` to a terminal). The usage text is printed |

## What every command prints first

A command that talks to the device starts with two lines that show which device it uses:

```
device key file serial: 1234-abcd-5678-ef90
device with serial 1234abcd5678ef90 at /dev/cu.usbmodem2101
```

The second line is left out when you give the port with `-p`. The examples below leave out both lines.

---

## Finding and checking the device

### -l

Lists the TectroSigner PQ devices that are plugged in, with the serial and the port of each. Use it to see whether the computer finds the device, and which port it got. No login needed, and no device key file.

```
$ tsigner -l
serial 1234abcd5678ef90  port /dev/cu.usbmodem2101  firmware 1.0  TectroSigner PQ
```

The firmware version and the product come from the USB descriptor of the device (`bcdDevice`), so `-l` needs no session. The product name comes from a table in `tsigner`, selected by the major version of the firmware. A device with a major version that `tsigner` does not know shows `firmware 2.0  unknown model, it needs a newer version of tsigner`, and the other commands refuse it.

With no device: `no TectroSigner PQ device (vendor 0x3975, product 0x0007) found`. On a system without a lookup the program says so, and then `-p` is needed. The same list works on FreeBSD.

### -V

Shows how this copy of `tsigner` was made: the system, the OpenSSL it is linked with and the library version. Use it to check an installation. No login needed, and no device key file.

```
$ tsigner -V
tsigner for macOS (the port is found through IOKit)
OpenSSL: OpenSSL 3.5 or later (the version that is linked)
sign and verify (ML-DSA-87 check with OpenSSL): yes
library: tectrosigner 0.1.1
```

The OpenSSL line shows the version that the program is linked with. It is 3.5 or later.

### info

Shows the state of the device, its firmware, the write protection and the flags, and checks that the device is the one that your device key file belongs to. Use it as the first check of a new device or after a fault. No login needed.

```
$ tsigner device.pub info
product:          TectroSigner PQ
serial:           1234abcd5678ef90 (1234-abcd-5678-ef90)
firmware:         1.0
protocol version: 1
device state:     Ready
image write protection: on
flags:            0x00 (00000000)
command retries:  0
sessions opened:  1
serial matches the device key file
```

- **product** is the name of the product, taken from the major version of the firmware (1 is TectroSigner PQ). A device whose major version `tsigner` does not know is refused with `this TectroSigner model (firmware 2.0) needs a newer version of tsigner`.
- **firmware** is the version of the firmware. The major version is the product and the minor version is a revision of the same product, so a 1.1 device is still a TectroSigner PQ.
- **device state** is `Uninitialized (no secrets set)` for a new device, `Ready` in normal use, `Resetting (a factory reset is not finished)`, `TAMPERED (keys without a valid state record, or damaged data)` or `STORAGE ERROR (the storage did not work)`. The last three print a warning that slot and PIN commands will be refused.
- **image write protection** is always `on` for a shipped device. A device that shows `off` is not a production unit. The values `not available` and `unknown` come with a warning that the storage is not in a normal state.
- **flags** are shown as raw bits. A production unit shows `0x00`. Bit 0 (`0x01`) is for internal use and prints nothing. Bit 3 (`0x08`) is set when a write to the internal storage of the device failed since power-up. The device works around the failing area and keeps working, and the bit is cleared at the next power-up. A healthy device never shows it. It prints `WARNING: a storage write failed since power-up, the device worked around it. Replug it, and contact support if this warning comes back.` Any other bit prints `WARNING: not a production unit (flags are not 0)`. With `0x09` only the storage warning is printed.
- **command retries** and **sessions opened** count the repeats of commands and the sessions of this run of `tsigner`. A run without a fault shows 0 and 1. A higher number means the line to the device had a fault, see [Faults on the line](#faults-on-the-line).
- If the serial of the device is not the serial of the device key file, the command fails with `the serial of the device differs from the device key file`.

### health

Runs the health test of the noise sources of the device. Use it to see that the device delivers good random data. No login needed.

```
$ tsigner device.pub health
health status: 0 (success)
```

A status other than 0 is a test failure, see [status-codes.md](status-codes.md). The exit code is 0 when the test passed and 1 when it did not.

---

## Random data

The details and the compliance use are in [random-data.md](random-data.md).

### entropy, noise, noise1, noise2

Downloads random data from the device: `entropy` is the random data for applications, and `noise`, `noise1` and `noise2` are raw noise for compliance tests and assessments. Use `-n` or `-b` to say how much, and `-o` to write it to a file. No login needed.

- `device.pub`: the device key file.
- `random.bin`, `noise.bin`: the files that receive the data.

```
$ tsigner device.pub entropy
block 0: 16000 bytes, first 16: 6257ca7d1fd321e6b7e4ad6b69610f10
```

Without `-o` the data is not stored, only the start of each block is shown. With `-o` it goes to a file:

```
$ tsigner -n 2 -o random.bin device.pub entropy
wrote random.bin
$ tsigner -b 1M -o noise.bin device.pub noise
wrote noise.bin
```

`random.bin` has 32,000 bytes and `noise.bin` has 1,048,576. `-b` cuts the last block, so the file has exactly the number of bytes you asked for.

With `-s` the line `wrote` is replaced by one statistics line on standard output. It says how many bytes were written, to which file, the download speed (1 KB is 1,024 bytes, and the time runs from the first block to the closed file), how many times a command was repeated and how many sessions were opened (the first one counts, so a run without a failure shows 1):

```
$ tsigner -s -b 1M -o noise.bin device.pub noise
Recorded 1048576 bytes to noise.bin file, download speed: 612.4 KB/s, retries: 0, sessions: 1
```

Ctrl-C stops a download within about a second. The file keeps the blocks that were written, the program prints `interrupted after N bytes` on standard error, there is no statistics line, and the exit code is 130. The port is closed cleanly, so the next command can use it at once. A second Ctrl-C ends the program at once.

Without `-s` no statistics are printed. `-s` works only with `-o` and with these four commands, and any other use gives exit code 2. `-q` hides the line like every other message, and with `-o /dev/stdout` the line goes to standard error.

To use the data in a pipe, write it to standard output. Messages then go to standard error:

```
tsigner -b 100K -o /dev/stdout device.pub entropy | sha256sum
```

### stream

Writes random data to standard output without end, until you press Ctrl-C or the reader closes the pipe. It is for tests that need many gigabytes. No login needed.

```
$ tsigner device.pub stream | some_test_program
```

The messages go to standard error. It prints no statistics, and it refuses `-s`.

`stream` refuses to write to a terminal (exit code 2) and takes no `-n`, `-b`, `-o` or `-s`. If the health test of the device fails during the stream, it stops with exit code 1. A fault on the line is repeated as described in [Faults on the line](#faults-on-the-line).

---

## Faults on the line

Sometimes the answer of the device is cut off, does not come or is damaged. `tsigner` then repeats the command in a new session, up to 3 tries in all. It prints nothing for a repeat, so a run stays quiet. This also holds for the first answer, when the session is opened.

- `info` shows the counts as `command retries` and `sessions opened`. `-s` shows them at the end of a download.
- If all 3 tries fail, the command ends with exit code 1 and an error on standard error that says `after 3 tries`.
- A status of the device, such as a wrong secret or a failed health test, is never repeated. A plain status byte in place of a reply (the device sends it only for a frame that it did not use) counts as a fault on the line, and the session is not used again.

**Repeated.** These commands change nothing on the device, or only count a try, so they are repeated: `info`, `list`, `pubkey`, `sign`, `health`, `entropy`, `noise`, `noise1`, `noise2` and the three logins (`login user`, `login admin` and `login reset`).

**Never repeated.** These commands change the device or a login, and the device may have done the work when the reply was lost, so a second send could do it twice: `init`, `logout`, `keygen`, `label`, `delete` (which unlocks the slot first), `passwd`, `unblock` and `factory-reset`. They end with the error of the line and a note that says what to check. The count of tries is not printed for them.

| Command | The note after the error |
|---|---|
| `keygen`, `label`, `delete` | `The command was not repeated, and the device may have done the work. Check the slots with list` |
| `init`, `factory-reset` | `The command was not repeated, and the device may have done the work. Check the device state with info` |
| `passwd`, `unblock` | `The command was not repeated, and the device may have changed the PIN. Check with info and then a login (a wrong secret uses a try)` |
| `logout` | `The command was not repeated, and the device may have kept the login. A new session, or closing the program, ends it` |

**Logins.** A login is repeated too. The device counts a try before it checks the secret. When the reply to a wrong secret is lost, the repeat uses another try, so a wrong secret can use up to 3 tries in all (and the error says `The device counts a try before it checks the secret, so a wrong secret may have used more than one try`). A right secret uses none. A plain status in place of the reply to a login means that the device did not use the frame, so the repeat does not use a try.

**Commands that need a login.** `list`, `pubkey` and `sign` are repeated in a new session, and the new session has no login.

- With `-f file`, the program reads the secret of the role from the file again, sends that login and repeats the command. The file must still be private and readable.
- Without `-f`, or with `-f -`, a prompt or a pipe cannot be read a second time. The repeat then ends with status 36 (not logged in) and the note `A new session was opened after a communication error, so the login is gone. Log in again and repeat the command`. Run the command again.
- If the device refuses the new login, the command ends with that status and is not repeated.

---

## Secrets

### init

Sets the three secrets (user PIN, admin PIN and reset code) of a new device. Use it once, when you get the device. It works only on a device that is Uninitialized, and no login is needed because the device has no secrets yet. See [secrets-and-roles.md](secrets-and-roles.md).

```
$ tsigner device.pub init
Enter the new user PIN:
Enter the user PIN again:
Enter the new admin PIN:
Enter the admin PIN again:
Enter the new reset code:
Enter the reset code again:
init done: the three secrets are set and the device is Ready. Log in with: login user|admin|reset
```

With `-f secrets.txt` the three lines of the file are used and nothing is asked. `secrets.txt` is a private file with the user PIN, the admin PIN and the reset code, one per line, see [secrets-and-roles.md](secrets-and-roles.md).

### login, logout

`login user|admin|reset` checks one secret and reports whether it is right. It does not keep you logged in: the login ends when `tsigner` ends, and every command that needs a login asks for its secret again. A wrong secret uses up one try. It needs the secret that you name.

```
$ tsigner device.pub login user
Enter the user PIN:
user PIN accepted (10 tries left, 1043 ms). The login lasts until this program ends, because the session ends with it.
```

A wrong secret prints `wrong user PIN: 9 tries left (1040 ms)`, and a blocked one `the user PIN is BLOCKED`.

`logout` clears the logins of the session. No login needed. Because every run is its own session, it prints `logout: status 0 (success)` and changes nothing that lasts.

### passwd

Changes the user PIN. You give the old PIN and the new PIN in the same command, and the device checks the old one first. Use it when you know the user PIN and want another. Needs the current user PIN.

```
$ tsigner device.pub passwd
Enter the current user PIN:
Enter the new user PIN:
Enter the new user PIN again:
the user PIN is changed (1050 ms)
```

With `-f` the file has two lines, the old and the new PIN. A wrong old PIN prints `wrong current user PIN: 9 tries left`.

### unblock

Sets the user PIN again when it is lost or blocked (`unblock user`, needs the admin PIN), or resets the try counter of a blocked admin PIN (`unblock admin`, needs the reset code).

```
$ tsigner device.pub unblock user
Enter the new user PIN:
Enter the new user PIN again:
Enter the admin PIN:
a new user PIN is set
```

The admin PIN sets a new user PIN, whether the old one was blocked or not. With `-f` the file has two lines, the admin PIN and the new user PIN.

```
$ tsigner device.pub unblock admin
Enter the reset code:
the counter of the admin PIN is reset, the admin PIN is the same
```

The reset code sets the try counter of the admin PIN back. A blocked reset code prints `the reset code is BLOCKED, the admin PIN can no longer be unblocked`.

### factory-reset

Erases every key and every secret on the device and makes it Uninitialized. Use it only when you really want to start again, because it cannot be undone. Needs the reset code, or no login at all in the two cases described below.

```
$ tsigner device.pub factory-reset
This ERASES EVERY KEY AND SECRET on the device for good. Type WIPE to confirm: WIPE
Enter the reset code:
factory-reset done: every key and secret is erased and the device is Uninitialized. Set it up again with: init
```

`-y` skips the question about `WIPE`. On an Uninitialized device it prints `the device is Uninitialized, there is nothing to erase`. When the reset code is blocked it says so and tries a reset without a login, which works only if all three secrets are blocked. A Tampered device is reset without a login. See [secrets-and-roles.md](secrets-and-roles.md).

---

## Keys

A slot is a number from 0 to 31. A label is at most 32 bytes. The keys are ML-DSA-87.

### keygen

Makes a new signing key (ML-DSA-87) in an empty slot of the device. The private key never leaves the device. Use it once for each key that you want to sign with. Needs the admin PIN. The key is created **locked**, which means that it cannot be deleted until the slot is unlocked, and `delete` does that.

```
$ tsigner -o release.pub device.pub keygen 3 "release key"
Enter the admin PIN:
slot 3: ML-DSA-87 key made, locked. Signing public key SHA-256 9f2c6a1be4d07a85c3f19d2e60b4a7718c5de3f0a1b29c64d8e7f5a3b0c1d2e4
signing public key (2592 bytes) written to release.pub
```

- `device.pub`: the device key file of your TectroSigner PQ, which came with the device.
- `3`: the slot for the new key, 0 to 31. It must be empty.
- `"release key"`: the label of the key, at most 32 bytes.
- `-o release.pub`: where to write the signing public key of the new key, 2,592 bytes.

**Save the signing public key** with `-o`, which writes the 2,592-byte key to a file. This signing public key is what others use to verify that your signatures are authentic. Unlike the device key file, you can share it with anyone. A key made in a slot never leaves the device and cannot be backed up, so plan for a lost or broken device, see [Keys never leave the device](overview.md#keys-never-leave-the-device).

Each time you sign, `tsigner` prints the SHA-256 fingerprint of the key the device used. Compare it with the fingerprint of the file you saved, so you know the signature comes from the same key. The fingerprint is the SHA-256 of the content of the file, so you can compute it yourself: `shasum -a 256 release.pub` on macOS, `sha256sum release.pub` on Linux and FreeBSD, or `certutil -hashfile release.pub SHA256` on Windows.

The slot must be empty. If it already holds a key, `keygen` fails with `the slot is in use (a key is there already)`. To reuse the slot, delete the old key first with `delete <slot>`.

### list

Lists the keys on the device with their slot, label and creation time. Use it to see which slots are in use. Needs the user PIN, or the admin PIN with `-A`. Empty slots are not shown.

Text that comes from the device or from the system (a label, a serial, a port name) is shown with every control character written as `\x0a` and so on, a backslash as `\\`, and every character that changes the direction of the text or has no width as `\u{202E}` and so on, so it can never move the cursor or forge a line on your terminal. The module does the same in its log.

```
$ tsigner device.pub list
Enter the user PIN:
slot  state    flags   algorithm  created (UTC)         label
   3  active   locked  ML-DSA-87  2026-12-26 14:03:11   release key
  12  active   -       ML-DSA-87  2026-12-27 09:15:42   test
```

The creation time is the time of the computer that made the key. A damaged slot shows `DAMAGED  (delete it with: delete <slot>)`.

### pubkey

Reads the signing public key of a slot from the device. With `-o` it writes the key to a file. Use it when you no longer have the file that you saved at `keygen`, or to check which key a slot holds. Needs the user PIN, or the admin PIN with `-A`.

```
$ tsigner -o release.pub device.pub pubkey 3
Enter the user PIN:
slot 3: signing public key SHA-256 9f2c6a1be4d07a85c3f19d2e60b4a7718c5de3f0a1b29c64d8e7f5a3b0c1d2e4
signing public key (2592 bytes) written to release.pub
```

- `device.pub`: the device key file of your TectroSigner PQ, which came with the device.
- `3`: the slot to read.
- `release.pub`: where to write the signing public key of the slot, 2,592 bytes.

### label

Changes the label of the key in a slot. The key itself does not change. A label is at most 32 bytes. Needs the admin PIN.

```
$ tsigner device.pub label 3 "release key 2026"
Enter the admin PIN:
slot 3: label changed
```

- `3`: the slot of the key.
- `"release key 2026"`: the new label.

### delete

Deletes a key for good (admin PIN). Use it when a key is not needed any more, or to make a slot free for a new `keygen`. A key is locked when it is made, and `delete` unlocks the slot by itself: it logs in, unlocks and deletes in one session. It asks you to type the slot number first.

```
$ tsigner device.pub delete 3
This erases the key in the slot for good. Type the slot number (3) to confirm: 3
Enter the admin PIN:
slot 3 deleted (a slot that was empty or damaged is clean now)
```

- `3`: the slot whose key is deleted.

`-y` skips the question. A damaged slot is cleaned the same way.

---

## Signing and verifying

### sign

Signs a file with the key in one of the device's slots. Needs the user PIN.

```
$ tsigner -o report.sig device.pub sign 3 report.pdf
```

- `device.pub`: the device key file of your TectroSigner PQ, which came with the device. `tsigner` uses it to find the device and open an encrypted session with it.
- `3`: the slot that holds the signing key, made earlier with `keygen`.
- `report.pdf`: the file you want to sign. It can be any file, up to 1 GiB.
- `-o report.sig`: where to write the signature, 4,627 bytes.

```
Enter the user PIN:
slot 3: signature made in 2660 ms and verified with OpenSSL ML-DSA-87 against the signing public key of the slot (SHA-256 9f2c6a1be4d07a85c3f19d2e60b4a7718c5de3f0a1b29c64d8e7f5a3b0c1d2e4)
Compare it with the signing public key you saved when the key was made: the device and this check both use the key that the device reports.
signature (4627 bytes) written to report.sig
```

Before writing the signature, `tsigner` checks it with OpenSSL against the signing public key of the slot. **A signature that doesn't verify is never written.**

The SHA-256 in the message is the fingerprint of the signing public key of the slot. Compare it with the fingerprint of the signing public key file you saved at `keygen`, so you know the right key signed.

To check the signature later, anyone with your signing public key uses `verify`. No device is needed:

```
$ tsigner verify release.pub report.pdf report.sig
```

Here `release.pub` is the signing public key you saved with `keygen -o`.

Two signatures of the same file differ. That's normal, because ML-DSA signatures are randomized, and every one of them verifies.

### verify

Checks that a signature is authentic and that the file hasn't changed since it was signed. It needs **no device and no login**, so anyone who has your signing public key can run it.

```
$ tsigner verify release.pub report.pdf report.sig
VALID: ML-DSA-87 signature verified with OpenSSL
```

- `release.pub`: the signing public key of the slot that signed, as saved with `keygen -o` or `pubkey -o` (2,592 bytes).
- `report.pdf`: the file that was signed.
- `report.sig`: the signature that `sign` wrote.

If the file was changed after signing, or the signature belongs to another file or key, the check fails. Here `changed.pdf` is a modified copy of `report.pdf`:

```
$ tsigner verify release.pub changed.pdf report.sig
NOT VALID: the signature does not verify for this message and signing public key
```

The exit code is 0 for a valid signature and 1 otherwise, so scripts can test the result. A file that isn't a signature at all, because its size is wrong, gives `NOT VALID: a signature is 4627 bytes, ... is ...`.

---

## Output files

A file that `-o` names for a signing public key (`keygen`, `pubkey`) or for a signature (`sign`) is written to a temporary file in the same folder, written to the disk, and renamed over the target, so a failed write never leaves half a file. An existing writable file is replaced and keeps its mode. `tsigner` refuses, and writes nothing, when the target is a symbolic link (links are not followed, name the file itself) or an existing file that you may not write (read-only). A device such as `/dev/null` is written to directly. The path is looked at first, before the PIN is asked and before the device is used (`keygen`, `pubkey` and `sign`), so a link, a folder, a read-only file or a folder that cannot be written is refused at once and no key or signature is made for it. The same checks run again when the file is written.

---

## Input files

The files that `sign` and `verify` read (the message, the signing public key and the signature) must be regular files. A device such as `/dev/zero`, a pipe or a folder is refused with `it is not a regular file`, because it would give data for ever or wait for ever. A file larger than 1 GiB is refused too. Write the data to a file first.

---

## Core dumps

`tsigner` switches core dumps off when it starts: the limit for core files is set to 0 on macOS, Linux and FreeBSD, and on Linux the process is also marked as not dumpable. A PIN is in the memory of the program while it is used, and a crash must not write it to a file. This is done by `tsigner` only. The library and the PKCS#11 module leave it to the program that loads them, because that is the choice of the application.

---

## Scripting

To use `tsigner` in a script:
- **Add `-q`**, so it prints nothing on standard output, and **test the exit code**: 0 for success, 1 for failure, 2 for wrong usage, and 130 when it was interrupted (`stream` ends with 0 on Ctrl-C, because that is how a stream ends).
- **Give the secrets with `-f secrets.txt`**, so nothing is asked. The file holds one secret per line (user PIN, admin PIN, reset code), and only you may read it (`chmod 600 secrets.txt`). `tsigner` refuses a file that others can read on macOS, Linux and FreeBSD, and it does not check the rights on Windows. `tsigner` reads the file to its end (`-f -` reads standard input, also when a pipe delivers it in small pieces), refuses a file over 1024 bytes, and refuses a file with more lines than the command takes, so a secret that was cut short or a line that was not meant is never used. A command takes the line of the secret it needs, see [secrets-and-roles.md](secrets-and-roles.md).
- **Add `-y` to `delete` and `factory-reset`**, which otherwise ask you to confirm on the terminal. Without a terminal, for example in a scheduled job, a command that would ask stops with an error.
- **Stop at the first failure, and never retry a refused login in a loop.** Every wrong secret uses one of its 10 tries. `tsigner` itself repeats a login only when a reply was lost on the line (see [Faults on the line](#faults-on-the-line)).

Examples:
```
# Sign report.pdf with the key in slot 3. The user PIN is the first line of secrets.txt.
tsigner -q -f secrets.txt -o report.sig device.pub sign 3 report.pdf || echo "signing failed"

# Check the signature with the signing public key saved at keygen (release.pub).
tsigner -q verify release.pub report.pdf report.sig && echo "signature is valid"
```
