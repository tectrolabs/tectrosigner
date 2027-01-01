# The device key file and the serial

## The device key file

Every device has its own **device key file**. It comes with the device on a small microSD card, normally as `tectro-signer-key-<serial>.pub`, and the documents call it `device.pub`. Copy it from the card to your computer (see [installing.md](installing.md)). It is a PEM text file that holds the ML-KEM-1024 public key of that device:

```
-----BEGIN PUBLIC KEY-----
...
-----END PUBLIC KEY-----
```

**Keep the device key file private.** Nobody but the owner of the device should have it. Without it nobody can open a session with the device, so nobody can try a secret, factory-reset the device or read entropy. A stolen device alone cannot even be tried. Do not send the file around, and do not mix it up with the signing public keys that you share with others, see [Two kinds of key files](#two-kinds-of-key-files).

**Make it private** after you copy it from the microSD card. On macOS, Linux and FreeBSD, only the owner may read it, and the folder that holds your device key files should be private too:

```
chmod 600 device.pub
chmod 700 ~/device-keys
```

On Windows remove the rights of other users:

```
icacls device.pub /inheritance:r /grant:r "%USERNAME%:R"
```

`tsigner` opens the file without following a link and checks the file that it opened, so the check and the read are about the same file.

- **It refuses** a file that other users can write (on Windows, that Everyone, Users or Authenticated Users can change), a file that is owned by another user (the owner must be you or root, and on Windows you, Administrators, SYSTEM or TrustedInstaller), a symbolic link, and anything that is not a regular file, such as a FIFO. It also refuses a file whose folder is a link or can be written by group or others (on Windows, a folder that Everyone, Users or Authenticated Users can change or that another user owns), because the file could be replaced there. A file that others can write could be replaced by another key, and a link could point to another file. The message says why and names the command that fixes it, for example `chmod 600 device.pub`, `chown $USER device.pub` or `chmod 700 <folder>`. `-q` does not hide a refusal.
- **It warns** on standard error when group or others can read the file (on Windows, when Everyone, Users or Authenticated Users can read it), and names the command that fixes it. It goes on, and `-q` hides the warning.

The PKCS#11 module applies the same rules to every device key file and every keys folder that it is given, and to the folder of a device key file that it is given alone (a file in a keys folder is covered by the check of that folder). It does not use a refused file, it does not use a keys folder that other users can write or that is a link (and then none of the files in it), and it writes the reason with the fix to its log. A warning goes to the log too, for a file or a folder that others can read, and the module uses the file anyway.

Every command of `tsigner` needs the file as its first argument:

```
tsigner device.pub info
```

The program uses the file for two things:

1. **To find the device.** The serial of the device is derived from the file, so with several devices on one computer each file selects its own device.
2. **To make the session.** The encrypted session is set up with this key. A device that does not hold the matching key cannot answer, so the file also makes sure that you talk to the device you think you do.

## The serial

The serial is the first 16 hexadecimal digits (lower case) of the SHA-256 of the raw key in the file. It is written in groups of four when it is shown to a person:

```
device key file serial: 1234-abcd-5678-ef90
```

The device reports the same string as its USB serial number. It is a 64-bit fingerprint of the key, so it does not reveal the key. `tsigner -l` lists the serials of the devices that are plugged in, and `tsigner device.pub info` checks that the device answers with the serial of the file (`serial matches the device key file`).

## How the device is found

`tsigner` looks for a USB device with vendor ID `0x3975` and product ID `0x0007` whose serial is the serial of the device key file.

| System | How |
|---|---|
| macOS | IOKit. The port is named after the USB location (`/dev/cu.usbmodemNNNN`), not after the serial |
| Linux | sysfs, for `/dev/ttyACM*` |
| Windows | the COM port, found through the system's device database |
| FreeBSD | the USB serial modem devices of the system (`umodem`), which give the port `/dev/cuaU0` for the first one |

On every system `-p <port>` overrides the lookup. The serial of the device key file is still checked by `info`, and a device with another key gives no answer.

```
tsigner -l
```

lists every TectroSigner PQ device with its serial, its port, the firmware version and the product:

```
serial 1234abcd5678ef90  port /dev/cu.usbmodem2101  firmware 1.0  TectroSigner PQ
```

## If the device key file is lost

TectroLabs keeps an encrypted copy of your device key file for 30 days after delivery, so it can send you a new one if the microSD card is lost or damaged. After that, the copy is deleted, and a lost device key file cannot be replaced: without it the device can no longer be used. Keep your own private backup of the file, apart from the device.

## Two kinds of key files

Do not mix up the device key file with the signing public keys:

| | Device key file (`device.pub`) | Signing public key (of a slot) |
|---|---|---|
| Algorithm | ML-KEM-1024 | ML-DSA-87 |
| Purpose | find the device and make the session | check signatures |
| Who may have it | **only the owner of the device** | everyone who checks your signatures. Share it |
| Format | PEM text file | 2,592 raw bytes |
| Where it comes from | with the device, on the microSD card | `keygen -o file` or `pubkey <slot> -o file` |

`tsigner verify` takes the signing public key, see [tsigner.md](tsigner.md).

## When the device is not found

| Message | Cause and fix |
|---|---|
| `no TectroSigner PQ device ... found on USB` | The device is not plugged in, the cable is a charge-only cable, or the system does not see it. On Linux and FreeBSD check the access rights, see [installing.md](installing.md) |
| `no TectroSigner PQ device with serial ... Found:` followed by a list | Devices exist but none has the serial of this device key file. The text ends with "this is probably the wrong device key file". Use the file that belongs to the device |
| `the device with serial ... is there but has no serial port` | The system has not set up the port yet, or another program holds it. Wait a few seconds, close other programs that use the port, then run it again |
| `more than one device with serial ...` | Give the port with `-p` |
| `no answer. The device sends nothing to a frame it cannot open ...` | The port is right but the device does not hold the key of this device key file. Use the right `device.pub` |
| `cannot open <port>: Permission denied` | Your user may not open the port, see [installing.md](installing.md) |
| `cannot open <port>: the port is busy (another program is using the device)` | Another program holds the device, for example a second `tsigner` or a program that uses the PKCS#11 module. A port can be used by one program at a time. Wait until it ends, or close it |
