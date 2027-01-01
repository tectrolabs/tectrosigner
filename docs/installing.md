# Installing what you built

This repository holds source code only. Build the software first, see [building.md](building.md). The build makes `tsigner` (`tsigner.exe` on Windows) and the PKCS#11 module in the build folder. Each of them is one file, and nothing else is needed to run it when you linked OpenSSL statically. This page tells where to put them and how to get access to the USB port on each system.

On macOS, Linux and FreeBSD `sudo cmake --install build` is an alternative to the `install` command below. It also installs the library, its headers and the PKCS#11 module, see [building.md](building.md).

You also need the device key file of your device, `device.pub`. It comes on a small microSD card in the package, normally named `tectro-signer-key-<serial>.pub`. Copy it from the card to your computer and keep it private: nobody but the owner of the device should have it, see [device-key-file.md](device-key-file.md). On macOS, Linux and FreeBSD run `chmod 600 device.pub`. On Windows run `icacls device.pub /inheritance:r /grant:r "%USERNAME%:R"`. `tsigner` warns on standard error when group or others can read the file, or when you do not own it, and then goes on. It refuses a file that others can write and a symbolic link. Do not share it. The signing public keys that `keygen -o` writes are the ones you share. TectroLabs keeps an encrypted copy of your device key file for 30 days after delivery, so it can send you a new one if the microSD card is lost or damaged. After that, the copy is deleted, and a lost device key file cannot be replaced: without it the device can no longer be used. Keep your own private backup of the file, apart from the device.

**Check a new device on arrival.** Run `tsigner device.pub info`. A new device shows the state `Uninitialized`. A device that shows `Ready` was set up by someone else and must not be used. Contact your supplier.

## macOS

```
sudo mkdir -p /usr/local/bin
sudo install -m 755 build/tsigner /usr/local/bin/
tsigner -V
```

The device needs no driver. It shows up as `/dev/cu.usbmodemNNNN` and `tsigner` finds it by itself.

## Linux (Ubuntu, Debian, Raspberry Pi OS)

```
sudo install -m 755 build/tsigner /usr/local/bin/
tsigner -V
```

On a Raspberry Pi use the 64-bit Raspberry Pi OS (`uname -m` prints `aarch64`). The 32-bit system is not supported.

The device appears as `/dev/ttyACM0` (or a higher number). Your user needs the right to open it. On Debian, Ubuntu and Raspberry Pi OS that is the group `dialout`. Do these steps in order:

1. Join the group:

   ```
   sudo usermod -aG dialout $USER
   ```

2. Add a udev rule. It is recommended: it gives the group `dialout` access to this device only and tells ModemManager (if it is installed) to leave the device alone. Put this line in `/etc/udev/rules.d/99-tectrosigner.rules`:

   ```
   SUBSYSTEM=="tty", ATTRS{idVendor}=="3975", ATTRS{idProduct}=="0007", MODE="0660", GROUP="dialout", ENV{ID_MM_DEVICE_IGNORE}="1"
   ```

   and load it:

   ```
   sudo udevadm control --reload-rules
   sudo udevadm trigger
   ```

3. Log out and in again, or restart the computer, so that the group applies.
4. Unplug the device and plug it in again. `tsigner -l` lists it when it works.

## FreeBSD

```
sudo install -m 755 build/tsigner /usr/local/bin/
tsigner -V
```

`tsigner` finds the device by the serial of the key file, as on the other systems, so `-p` is only needed to name a port yourself. The device is normally `/dev/cuaU0`, and `tsigner -l` shows which port each device got. The `cuaU` devices belong to the group `dialer`, so add your user to it:

`tsigner` sets the speed of the port to 921600 baud on FreeBSD. The device ignores the speed, but FreeBSD sizes the input queue of a port from it, and the default of 9600 baud gives a queue of about 2 KB that a reply of the device overflows.

```
pw groupmod dialer -m yourname
```

Log out and in again for the group to apply. Then, if you want to name the port:

```
tsigner -p /dev/cuaU0 device.pub info
```

## Windows 11

Make a folder of your choice and copy `tsigner.exe` into it. In PowerShell (`Copy-Item` does not create the folder):

```
New-Item -ItemType Directory -Force C:\tools\tsigner
Copy-Item build\tsigner.exe C:\tools\tsigner\
cd C:\tools\tsigner
```

Then run:

```
.\tsigner.exe -V
.\tsigner.exe -l
```

The device needs no driver, Windows uses its own USB serial driver. The device shows up in the Device Manager under "Ports (COM & LPT)" as a COM port. `tsigner` finds it by itself. If you want to name the port, use `-p COM5` (your number).

```
.\tsigner.exe -p COM5 device.pub info
```

Secrets are asked on the console without echo. On Windows the `-f` file is read as it is, so keep it in a folder that only you can read.

Keep the device key file in a folder under your user folder (`%USERPROFILE%`), for example `%USERPROFILE%\tectrosigner`, which is private by default. Do not keep it in a folder that you made under `C:\` (such as `C:\tools\tectrosigner`), because all users can change such a folder, and `tsigner` and the PKCS#11 module refuse a key file in it. If you must use such a folder, make it private first with `icacls "C:\tools\tectrosigner" /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"`. The refusal message shows this command.

## The PKCS#11 module

The build makes the PKCS#11 module in the `pkcs11` folder of the build folder (`libtectrosigner-pkcs11.dylib`, `libtectrosigner-pkcs11.so` or `tectrosigner-pkcs11.dll`). With a static OpenSSL it is one file, and it needs the same access to the port as `tsigner`. How to install, configure and use it is in [pkcs11.md](pkcs11.md).

## Check the installation

```
tsigner -V
```

prints the system the program was made for, the OpenSSL it contains (3.5 or later) and the library version, for example:

```
tsigner for macOS (the port is found through IOKit)
OpenSSL: OpenSSL 3.5 or later (the version that is linked)
sign and verify (ML-DSA-87 check with OpenSSL): yes
library: tectrosigner 0.1.1
```

With the device plugged in:

```
tsigner -l
```

```
serial 1234abcd5678ef90  port /dev/cu.usbmodem2101  firmware 1.0  TectroSigner PQ
```

If it says that no device was found, see the checks at the end of [device-key-file.md](device-key-file.md).

## Updating and removing

Build the new version and replace the file, or delete it. `tsigner` keeps no settings and writes no files, other than the ones you ask for with `-o`.
