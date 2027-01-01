# The PKCS#11 module: setup guide

The PKCS#11 module lets any program that speaks PKCS#11 use the signing keys of the device: `pkcs11-tool`, OpenSSL (through the PKCS#11 provider), web servers, signing tools and your own programs. The keys never leave the device. The program asks the device for a signature.

This page shows how to install the module, configure it, sign and verify with it, and fix the usual problems. What the module offers to an application and what it refuses is in the [reference](pkcs11-reference.md).

The output under a command is what the command prints. The serial, the paths and the keys in it are replaced by the values of the examples.

In PKCS#11 a slot is a device: each connected TectroSigner PQ is one PKCS#11 slot with one token. The 32 places for keys inside the device are called key slots on this page. The key slot number is the CKA_ID of the two objects of its key.

## Quick start

These steps take you from nothing to a first signature that `tsigner verify` accepts. They use a key in key slot 31, and every name they use is explained in the sections below. Steps 1 to 7 are needed. The p11-kit registration, the configuration file and the log (the section Configuration) are optional.

1. Install the tools. On Debian and Ubuntu:

   ```sh
   sudo apt install opensc pkcs11-provider
   ```

   `opensc` gives you `pkcs11-tool`. `pkcs11-provider` is the OpenSSL provider and is needed only if you want to sign with `openssl` (see [With OpenSSL and the PKCS#11 provider](#with-openssl-and-the-pkcs11-provider)). `tsigner` and the module come from the build in step 2.
2. Build the software (see [building.md](building.md)) and install it. This puts the module, `tsigner` and the library into `/usr/local`:

   ```sh
   sudo cmake --install build
   ```
3. On Linux and FreeBSD give your user access to the port of the device (see [installing.md](installing.md)), then plug the device in.
4. Set the variables to your own values, then make the folder with the device key file and the PIN file. The values here are examples, replace them (above all `SERIAL`, which `tsigner -l` shows). `/media/card` is where the microSD card of the device is mounted. The full list of variables is in [Variables used in the examples](#variables-used-in-the-examples).

   ```sh
   MODULE=/usr/local/lib/libtectrosigner-pkcs11.so
   KEYS=$HOME/device-keys
   PIN_FILE=$HOME/.user-pin
   SERIAL=1234abcd5678ef90
   mkdir -p "$KEYS"
   chmod 700 "$KEYS"
   cp /media/card/tectro-signer-key-$SERIAL.pub "$KEYS/device.pub"
   chmod 600 "$KEYS/device.pub"
   (umask 077; printf '%s\n' 'your user PIN' > "$PIN_FILE")
   chmod 600 "$PIN_FILE"
   ```
5. Make a key once, in an empty key slot. This asks for the admin PIN and writes the signing public key that you share with the people who check your signatures:

   ```sh
   tsigner -o release-key.pub "$KEYS/device.pub" keygen 31 release-key
   ```
6. Tell the module where the device key files are:

   ```sh
   export TECTROSIGNER_KEYS="$KEYS"
   ```
7. Sign a file with the key (it asks for the user PIN) and check the signature with `tsigner`. The `--id 1f` is key slot 31:

   ```sh
   echo "my first file" > report.txt
   pkcs11-tool --module "$MODULE" --login --sign -m ML-DSA --id 1f -i report.txt -o report.sig
   tsigner verify release-key.pub report.txt report.sig
   ```

   `tsigner` prints `VALID: ML-DSA-87 signature verified with OpenSSL`.

## Names used on this page

The names are in this table. The examples use the shell variables of the next section.

| What | Name |
|---|---|
| The module file, macOS | `libtectrosigner-pkcs11.dylib` (one file for Apple silicon and Intel) |
| The module file, Linux and FreeBSD | `libtectrosigner-pkcs11.so` |
| The module file, Windows | `tectrosigner-pkcs11.dll` |
| The environment variable for device key files | `TECTROSIGNER_KEYS` |
| The environment variable for the configuration file | `TECTROSIGNER_PKCS11_CONF` |
| The configuration file | `pkcs11.conf` in the folder `tectrosigner` (Windows and the macOS library folder: `TectroSigner`), see [The configuration file](#the-configuration-file) |
| The token | label `TectroSigner PQ <serial>`, model `TectroSigner PQ`, manufacturer `TectroLabs L.L.C.`, serial number = the serial of the device |

## Variables used in the examples

The values below are **examples. Replace them with your own**, above all `SERIAL`, which is the serial of your device (`tsigner -l` shows it). The folder of the device key files and the PIN file do not exist yet, you must create them:

```sh
MODULE=/usr/local/lib/libtectrosigner-pkcs11.so   # where you put the module file
KEYS=$HOME/device-keys                          # a folder with the device.pub files
PIN_FILE=$HOME/.user-pin                        # a file with your user PIN as its only line, readable by you only (chmod 600)
SERIAL=1234abcd5678ef90                         # the serial of the device (tsigner -l shows it)
CONF=$HOME/.config/tectrosigner/pkcs11.conf       # a configuration file, see below
LOG=/tmp/pkcs11-module.log                      # a log file, see below
```

Make the folder, copy the device key file of your device into it (here from the microSD card, mounted at `/media/card`), and make the PIN file. Both stay private. The `umask` makes the PIN file private from the start. The `printf` line shows your PIN on the screen:

```sh
mkdir -p "$KEYS"
chmod 700 "$KEYS"
cp /media/card/tectro-signer-key-$SERIAL.pub "$KEYS/device.pub"
chmod 600 "$KEYS/device.pub"
(umask 077; printf '%s\n' 'your user PIN' > "$PIN_FILE")
chmod 600 "$PIN_FILE"
```

The line with `printf` also puts your PIN into the history of the shell, so delete that line from the history afterwards (`history -d`). To type the PIN without showing it on the screen or putting it in the history, use this instead of the `printf` line: `read -r -s P && printf '%s\n' "$P" > "$PIN_FILE"; unset P`.

The examples use a key in key slot 31 with the label `release-key`. Its object id is `1f` (the key slot number as one byte). Make your own keys with `tsigner keygen` (see [tsigner.md](tsigner.md)), and give the id and the label of your key in the commands.

## Installing

Copy the module file of your platform (it is built in the `pkcs11` folder of the build folder, see [building.md](building.md)) to a place that every program can read, for example `/usr/local/lib` on macOS, Linux and FreeBSD, or a folder of your choice on Windows. `sudo cmake --install build` does it for you. It puts the module into `lib/` under the prefix (`/usr/local/lib` by default), together with `tsigner` and the library, see [building.md](building.md). To copy it by hand instead, use the `.dylib` file on macOS and the `.so` file on Linux and FreeBSD:

```
sudo install -m 755 build/pkcs11/libtectrosigner-pkcs11.so /usr/local/lib/
```

On Windows copy `tectrosigner-pkcs11.dll` to a folder of your choice. `Copy-Item` does not create the folder:

```
New-Item -ItemType Directory -Force C:\tools\tsigner
Copy-Item build\pkcs11\tectrosigner-pkcs11.dll C:\tools\tsigner\
```

The module contains everything it needs. There is nothing else to install and no driver.

On Linux and FreeBSD the user needs access to the serial port of the device, as for `tsigner` (see [installing.md](installing.md)). Programs that load the module run as that user.

**One program at a time.** A serial port can be used by one program at a time. While an application has a session open, `tsigner` and every other program that uses the device get the error "the port is busy". The module closes the port when the last session is closed.

### Registering the module with p11-kit

On systems that use p11-kit (most Linux systems, and macOS with Homebrew) a file in the folder `pkcs11/modules` of your configuration makes the module known to every program that uses p11-kit. The folder is `$XDG_CONFIG_HOME/pkcs11/modules`, usually `~/.config/pkcs11/modules`, or `/etc/pkcs11/modules` for all users.

```sh run
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/pkcs11/modules"
printf 'module: %s\n' "$MODULE" > "${XDG_CONFIG_HOME:-$HOME/.config}/pkcs11/modules/device.module"
p11-kit list-modules | grep -A8 -i 'pkcs11-module\|device'
```

```text
module: device
    path: /usr/local/lib/libtectrosigner-pkcs11.so
    uri: pkcs11:library-description=TectroSigner%20PQ%20PKCS%2311%20module;library-manufacturer=TectroLabs%20L.L.C.
    library-description: TectroSigner PQ PKCS#11 module
    library-manufacturer: TectroLabs L.L.C.
    library-version: 0.1
```

## Configuration

### The device key files

The module needs the device key file of each device (`device.pub`, which stays private, see [device-key-file.md](device-key-file.md)), because the session with the device is set up with it. Put the files of all your devices into one folder, and tell the module where it is:

```sh run
export TECTROSIGNER_KEYS="$KEYS"
ls "$KEYS"
```

```text
device-1.pub
```

- Every file with the ending `.pub` in the folder is read. **The file name does not matter**: the module finds out which device a file belongs to from its content. You can also name single files. Several folders and files are separated by `:` (by `;` on Windows).
- A device that is plugged in but has no device key file is not shown, because the module cannot talk to it. The module notes it in its log (see below).
- Two files with the same serial: the first one is used.
- The module looks at the device key files again when it sees a device without one (at most once a second), so you can add a file while a program runs.

### The configuration file

For a program that you cannot give an environment variable (a browser, a service), use a configuration file. It is a text file with one setting per line. A line that starts with `#` is a comment.

```text
# the folder with the device key files (every *.pub in it is read), and one more file
keys = /home/anna/device-keys
key = /srv/keys/device-2.pub
# a port for a serial, to force a port (the lookup finds it otherwise)
port 1234abcd5678ef90 = /dev/cuaU0
# a log of what the module does (it never holds a secret or a key). Without it nothing is written
log = /tmp/pkcs11-module.log
```

`~/` at the start of a path is your home folder. The module reads the first of these files that exists:

1. the file that the environment variable for the configuration file names (and no other),
2. Linux and FreeBSD: `$XDG_CONFIG_HOME/tectrosigner/pkcs11.conf`, then `~/.config/tectrosigner/pkcs11.conf`, then `/etc/tectrosigner/pkcs11.conf`,
3. macOS: the same, and also `~/Library/Application Support/TectroSigner/pkcs11.conf` after the one in `~/.config`,
4. Windows: `%APPDATA%\TectroSigner\pkcs11.conf`, then `%PROGRAMDATA%\TectroSigner\pkcs11.conf`.

The module uses the configuration file only when it is a regular file (not a link and not a FIFO), owned by you or by root, that nobody else can write, and at most 64 KiB. On Windows the owner must be you, Administrators, SYSTEM or TrustedInstaller, and Everyone, Users and Authenticated Users must not be able to change the file. The folder of the file must not be a link and must not be writable by others either (on Windows, changeable by Everyone, Users or Authenticated Users, or owned by another user), because somebody who can write the folder could put another file in its place, with another log, keys folder or port. So make the folder private with `chmod 700` (a folder that `mkdir` makes with a group write bit, as on Ubuntu, is refused), or keep the file in a folder under `%USERPROFILE%` on Windows. The same holds for a file that the environment variable names. Otherwise the module does not use the file, and says why on standard error and in the log. The environment variable for key files is added to what the file says. A program that runs with more rights than the user who started it (setuid or setgid) ignores both environment variables and the home folder variable, so only the files in the usual places are read. The configuration never holds a secret or a key.

```sh run
cat > "$CONF" <<EOF
keys = $KEYS
log = $LOG
EOF
TECTROSIGNER_PKCS11_CONF="$CONF" TECTROSIGNER_KEYS= pkcs11-tool --module "$MODULE" -L | head -3
```

```text
Available slots:
Slot 0 (0x1): TectroSigner PQ USB device 1234abcd5678ef90
  token label        : TectroSigner PQ 1234abcd5678ef90
```

### Forcing a port

On macOS, Linux, FreeBSD and Windows the module finds the port of a device by itself. A `port` line (`port <serial> = /dev/cuaU0`) forces a port, for a device that the lookup does not find.

### The log

With a `log` line the module writes one line for each event that matters. It never writes a secret or a key. The module makes the file private (mode 600, on macOS, Linux and FreeBSD), only appends to it and does not follow a link in its place. It does not use an existing log file that is not a regular file (a FIFO, for example) or that group or others can use in any way (mode 600 is required, so a script or a key file with mode 644 never gets lines appended), and says so once on standard error (`chmod 600` fixes the second case). On Windows the module makes the log private in the same way (only you can use it), and it does not use a log file that is a link, that is owned by another user or that Everyone, Users or Authenticated Users can use. A control character in a logged text, such as a line break in a label or a serial that a device sent, is written as `\x0a` and so on, a backslash as `\\`, and a character that changes the direction of the text or has no width as `\u{202E}` and so on, so one event is always one line and the text reads as it was sent. Each line starts with the time (UTC). The lines are:

| Line | Meaning |
|---|---|
| `device <serial> has no key file, it is not shown` | A device is plugged in and the module has no device key file (`device.pub`) for it. It is written once for each device |
| `port busy: ...` | Another program holds the port |
| `cannot open the port: ...` | The port could not be opened |
| `the device did not accept a session: ...` | The device refused the session, or the device key file does not belong to it |
| `the device stopped answering: ...` | The device did not answer after the repeats of the library |
| `the port failed: ...` | The port failed while a command ran, for example because the cable was pulled |
| `cannot read the token info: ...` | The module could not read the state of the device for `C_GetTokenInfo` |
| `the port is busy, the token info of <serial> is not read` | The same, because another program holds the port |
| `cannot list the devices: ...` | The system did not give the list of USB devices |
| `the signature of the device did not verify, it was not returned` | The check of a signature failed, see [the reference](pkcs11-reference.md#every-signature-is-checked) |
| `configuration: ...` and `key files: ...` | A line of the configuration, or a key file, that could not be used. It is also the refusal of a device key file or a keys folder that other users can write or that is a symbolic link: `refused: ... can be written by other users ... chmod 600` (the file or the folder is not used), and the warning that a file or folder is not private: `warning: ... can be read by other users ... chmod 600` (the file is used anyway) |

## Signing and verifying

The commands below need a key in key slot 31 with the label `release-key`, and its signing public key in `release-key.pub` (see [tsigner.md](tsigner.md)). The mechanism, its parameters and the checks that the module makes are in the [reference](pkcs11-reference.md#the-mechanism).

### With pkcs11-tool

`pkcs11-tool` is part of OpenSC (version 0.27 or later has ML-DSA, tested with 0.27.0~rc1, the package of Ubuntu 26.04, and with 0.27.1). It asks for the user PIN on the terminal. The files here are made up for the example: `report.txt` is a file of 800 bytes, `backup.tar` a file of 8 MiB.

```sh run
pkcs11-tool --module "$MODULE" --login --sign -m ML-DSA --id 1f -i report.txt -o report.sig
wc -c report.sig
tsigner verify release-key.pub report.txt report.sig
pkcs11-tool --module "$MODULE" --login --verify -m ML-DSA --id 1f -i report.txt --signature-file report.sig
```

```text
Using slot 0 with a present token (0x1)
Logging in to "TectroSigner PQ 1234abcd5678ef90".
Please enter User PIN: 
Using signature algorithm ML-DSA
    4627 report.sig
VALID: ML-DSA-87 signature verified with OpenSSL
Using slot 0 with a present token (0x1)
Logging in to "TectroSigner PQ 1234abcd5678ef90".
Please enter User PIN: 
Using signature algorithm ML-DSA
Signature is valid
```

The signature is checked with `tsigner verify`, which needs only the signing public key (the 2,592 bytes that `tsigner keygen -o` or `tsigner pubkey -o` writes). A file of any size works, in as many parts as `pkcs11-tool` makes (see [multi part signing](pkcs11-reference.md#multi-part-signing-and-verifying)):

```sh run
pkcs11-tool --module "$MODULE" --login --sign -m ML-DSA --id 1f -i backup.tar -o backup.sig
tsigner verify release-key.pub backup.tar backup.sig
pkcs11-tool --module "$MODULE" --login --verify -m ML-DSA --id 1f -i backup.tar --signature-file backup.sig
```

```text
Using slot 0 with a present token (0x1)
Logging in to "TectroSigner PQ 1234abcd5678ef90".
Please enter User PIN: 
Using signature algorithm ML-DSA
VALID: ML-DSA-87 signature verified with OpenSSL
Using slot 0 with a present token (0x1)
Logging in to "TectroSigner PQ 1234abcd5678ef90".
Please enter User PIN: 
Using signature algorithm ML-DSA
Signature is valid
```

Read the signing public key from the module (a DER structure, the last 2,592 bytes of it are the key) and check that it is the key that `tsigner` made:

```sh run
pkcs11-tool --module "$MODULE" --login --read-object --type pubkey --id 1f -o release-key.der
tail -c 2592 release-key.der | cmp - release-key.pub && echo "the same key"
```

```text
Using slot 0 with a present token (0x1)
Logging in to "TectroSigner PQ 1234abcd5678ef90".
Please enter User PIN: 
the same key
```

Random numbers from the device (no login needed):

```sh run
pkcs11-tool --module "$MODULE" --generate-random 32 -o random.bin
wc -c random.bin
```

```text
Using slot 0 with a present token (0x1)
      32 random.bin
```

### With OpenSSL and the PKCS#11 provider

OpenSSL 3.5 or later signs with a key of the device through the PKCS#11 provider ([pkcs11-provider](https://github.com/openssl-projects/pkcs11-provider), version 1.1 or later, tested with 1.2.0 and 1.3.0). Install the provider from your distribution or build it, make OpenSSL find it (`OPENSSL_MODULES` is the folder that holds `pkcs11.so`, or `pkcs11.dylib` on macOS), and tell it which module to use. On Debian and Ubuntu the package `pkcs11-provider` puts the provider where OpenSSL finds it, so `OPENSSL_MODULES` is not needed there. The PIN comes from a file, so it is never on a command line.

```sh run
export PKCS11_PROVIDER_MODULE="$MODULE"
openssl list -providers -provider pkcs11 -provider default | grep -A3 pkcs11
```

```text
  pkcs11
    name: PKCS#11 Provider
    version: 1.3.0
    status: active
```

The keys are named by a PKCS#11 URI. This one selects the private key of the example (`<serial>` is the serial of the device):

```sh run
KEY="pkcs11:serial=$SERIAL;object=release-key;type=private?pin-source=file:$PIN_FILE"
openssl storeutl -provider pkcs11 -provider default -noout -text "pkcs11:serial=$SERIAL;object=release-key?pin-source=file:$PIN_FILE" | head -4
openssl pkeyutl -sign -rawin -provider pkcs11 -provider default -inkey "$KEY" -in report.txt -out report-openssl.sig
tsigner verify release-key.pub report.txt report-openssl.sig
```

```text
0: Pkey
PKCS11 ML-DSA-87 Private Key (20736 bits)
[Can't export and print private key data]
URI pkcs11:model=TectroSigner%20PQ;manufacturer=TectroLabs%20L.L.C.;serial=1234abcd5678ef90;token=TectroSigner%20PQ%201234abcd5678ef90;id=%1F;object=release-key;type=private
VALID: ML-DSA-87 signature verified with OpenSSL
```

With a context string (here `abc`, given as hex). `tsigner verify` has no context and refuses the signature, so check it with OpenSSL alone and the signing public key from the module (the DER file read above), once with the context and once without:

```sh run
openssl pkeyutl -sign -rawin -provider pkcs11 -provider default -inkey "$KEY" -pkeyopt hexcontext-string:616263 -in report.txt -out report-ctx.sig
openssl pkeyutl -verify -rawin -pubin -inkey release-key.der -keyform DER -pkeyopt hexcontext-string:616263 -in report.txt -sigfile report-ctx.sig
openssl pkeyutl -verify -rawin -pubin -inkey release-key.der -keyform DER -in report.txt -sigfile report-ctx.sig 2>/dev/null || echo "refused without the context, as it should"
```

```text
Signature Verified Successfully
Signature Verification Failure
refused without the context, as it should
```

Verifying through the provider, with the public key object of the device:

```sh run
PUB="pkcs11:serial=$SERIAL;object=release-key;type=public?pin-source=file:$PIN_FILE"
openssl pkeyutl -verify -rawin -provider pkcs11 -provider default -pubin -inkey "$PUB" -in report.txt -sigfile report-openssl.sig
```

```text
Signature Verified Successfully
```

The device signs hedged, so `-pkeyopt deterministic:1` is refused:

```sh run
openssl pkeyutl -sign -rawin -provider pkcs11 -provider default -inkey "$KEY" -pkeyopt deterministic:1 -in report.txt -out never.sig 2>/dev/null || echo "refused, the device cannot sign deterministically"
```

```text
refused, the device cannot sign deterministically
```

### Standard CMS signatures with OpenSSL

A CMS signature is a standard signed file (RFC 5652, the format behind `openssl cms` and S/MIME). It carries the signature, the certificate of the signer and, in the attached form, the file itself. The detached form carries no file, so you keep the file and the signature side by side. For ML-DSA the format follows RFC 9882. Anyone with OpenSSL can check a CMS signature, with no device and no module.

The device signs the signed attributes of the CMS file, and these hold the digest of your file. So `tsigner verify` with the plain file does not apply to a CMS file. Use `openssl cms -verify`.

Set up the provider as in the section above (`PKCS11_PROVIDER_MODULE`, and `OPENSSL_MODULES` where needed). Then name the private key of the example:

```sh
KEY="pkcs11:serial=$SERIAL;object=release-key;type=private?pin-source=file:$PIN_FILE"
```

1. Make a self-signed certificate for the key. CMS needs a certificate for the signer. The certificate holds the public key and is signed once by the device. It is valid for the days that you give, and a CMS signature is refused after that:

   ```sh
   openssl req -x509 -new -provider pkcs11 -provider default -key "$KEY" -subj "/CN=Release signer" -days 365 -out cert.pem
   ```
2. Sign the file, attached (the file is inside the result) and detached (the file stays apart):

   ```sh
   openssl cms -sign -nodetach -binary -in report.txt -signer cert.pem -inkey "$KEY" -md sha512 -provider pkcs11 -provider default -outform DER -out report.p7m
   openssl cms -sign -binary -in report.txt -signer cert.pem -inkey "$KEY" -md sha512 -provider pkcs11 -provider default -outform DER -out report.p7s
   ```
3. Verify without the device. Only the default provider is used, so give `-CAfile` the certificate that you trust:

   ```sh
   openssl cms -verify -binary -inform DER -in report.p7m -CAfile cert.pem -out report-extracted.txt
   openssl cms -verify -binary -inform DER -in report.p7s -content report.txt -CAfile cert.pem -out /dev/null
   ```

   OpenSSL prints `CMS Verification successful`. For the attached form, `report-extracted.txt` is the signed file. A file that was changed after signing fails with `CMS Verification failure`.

Two rules:

- With OpenSSL 3.5 pass `-md sha512`. Without it `openssl cms -sign` stops with `no default digest`. OpenSSL 4.x chooses a digest itself.
- Do not use `-noattr`. Without signed attributes OpenSSL 3.5 cannot make or check an ML-DSA signature the standard way, and the result is not a valid CMS signature.

The certificate is only as trustworthy as the way you give it to the people who verify. A self-signed certificate proves nothing by itself, so hand it over by a channel that they trust, as you do with the signing public key.

### Core dumps and the memory of the PIN

The module does not switch off core dumps, and it does not lock memory, because that is the choice of the program that loads it. The PIN that you give to `C_Login` is in the memory of that program while the login runs, and a crash could write it into a core file. `tsigner` switches core dumps off for itself. A program that uses the module should do the same at its start (the limit for core files set to 0, and on Linux `prctl(PR_SET_DUMPABLE, 0)`), and should consider `mlock` (`VirtualLock` on Windows) for the memory that holds the PIN, if its memory may hold one.

## Troubleshooting

**The program shows no slot.** The module shows a device only when it has the device key file (`device.pub`) of that device. Check that the folder with the device key files is known (the environment variable, or the configuration file) and that a `.pub` file of this device is in it. With no key file at all:

```sh run
TECTROSIGNER_KEYS=/nonexistent pkcs11-tool --module "$MODULE" -L || echo "(pkcs11-tool ends with an error when there is no slot)"
```

```text
Available slots:
No slots.
(pkcs11-tool ends with an error when there is no slot)
```

Add a `log` line to the configuration (see above) to see why: the log says "device ... has no key file, it is not shown" with the serial (once for each device), and names device key files that could not be read.

**"The port is busy", or `CKR_DEVICE_ERROR` when a session is opened.** Another program holds the device: `tsigner`, another PKCS#11 program, or a program of yours that still has a session open. Close it. Here `tsigner` is streaming random numbers while a program tries to open a session:

```sh run
tsigner device.pub stream > /dev/null 2>&1 &
STREAM=$!
sleep 2
pkcs11-tool --module "$MODULE" --login -O || echo "failed: the device is used by another program"
kill $STREAM
wait $STREAM 2>/dev/null || true
```

```text
Using slot 0 with a present token (0x1)
error: PKCS11 function C_OpenSession failed: rv = CKR_DEVICE_ERROR (0x30)
Aborting.
failed: the device is used by another program
```

With the log on, the line says `port busy`. Run it again after the other program ended.

**`CKR_DEVICE_ERROR` and the port is not busy.** The device did not answer or it is in an error state. Check it with `tsigner device.pub info` (the state, and the flags). Unplug the device and plug it in again.

**A wrong PIN.** Stop and check. Each wrong PIN uses a try, and after 10 the PIN is blocked. The token flags (`pkcs11-tool -L` lists them, and so does `C_GetTokenInfo`) warn as the tries run out.

**The program cannot load the module.** On Linux and FreeBSD check the rights of the file and the folder. The module needs only the system libraries (glibc on Linux). On macOS the system may ask you to allow a module that you copied from another computer.

**The module works with `pkcs11-tool` but a program does not see the keys.** The keys appear after the login. A program that searches for public objects before it logs in finds none, and it has to log in first (the programs that use a PIN from a URI, as OpenSSL does, do).

**A signature with a context does not verify with `tsigner verify`.** `tsigner` uses the empty context. Verify it with the same context in another tool, or sign without a context.

**A large file takes time.** The device is asked once, whatever the size. What takes the time is reading the file and hashing it in the program. The signature itself takes the time that `tsigner sign` takes.

## Next

- [The reference](pkcs11-reference.md) lists the key objects, the sessions and the login, the mechanism, what the module refuses and the errors.
- [secrets-and-roles.md](secrets-and-roles.md) tells how a blocked user PIN is unblocked.
