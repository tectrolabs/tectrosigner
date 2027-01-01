# Overview

## The device

TectroSigner PQ is a USB device that makes random numbers and holds signing keys that never leave it. It appears on the computer as a USB serial port. The host software talks to it over an encrypted session.

What it does:

- **Post-quantum signatures.** It makes ML-DSA-87 key pairs (FIPS 204) inside the device and signs with them. The private key cannot be read out. It has 32 key slots, numbered 0 to 31, and each slot has a label of up to 32 bytes.
- **Random data.** It delivers random bytes (`entropy`) and, for compliance testing, the raw noise of its noise sources (`noise`, `noise1`, `noise2`). See [random-data.md](random-data.md).
- **Three secrets.** A user PIN, an admin PIN and a reset code protect it. They are set once with `init`. See [secrets-and-roles.md](secrets-and-roles.md).

Which commands need which secret is listed in [secrets-and-roles.md](secrets-and-roles.md).

## The session

Every program that talks to the device first makes a session. The host uses the device key file (`device.pub`, see [device-key-file.md](device-key-file.md)) to set up an encrypted channel (ML-KEM-1024 key encapsulation, then AES-256-GCM). Every command and every reply is encrypted and authenticated, and the device answers nothing to a message it cannot open. The session ends when the program ends. The device also ends it after three damaged messages in a row.

**The device key file must be kept private.** It holds the public key of the device, and without it nobody can open a session, so nobody can try a secret, factory-reset the device or read entropy. A stolen device alone cannot even be tried. Nobody but the owner of the device should have the file. The signing public keys that you share for verifying signatures are a different kind of key, see [device-key-file.md](device-key-file.md#two-kinds-of-key-files).

A login lasts as long as its session. `tsigner` makes one session for every run, so every run that needs a secret asks for it.

## Keys never leave the device

A key made in a slot can never be exported, copied or backed up. No command, no function of the library and no call of the PKCS#11 module can do it. This is deliberate: there is no export path to attack.

Inside the device, every key is stored encrypted and authenticated, so the keys cannot be read from its memory chip, and a key that was changed there is refused.

It also means that the keys live and die with the device. If the device is lost, broken or factory-reset, its keys are gone for good, so plan for it. If every secret is lost, the device can be factory-reset once all three are blocked, but its keys cannot be recovered.

Three practices help:

- **Two devices, two keys.** Make a key on each device and let everyone who verifies your signatures trust both signing public keys, so one device can fail.
  If a verifier checks a key whose hash is fused into hardware, such as a boot ROM, include the signing public keys of both devices in what you fuse, and test-sign with each device before fusing. A hash of one key alone gives up the second device.
- **A key hierarchy.** Keep a long-term key on one device and use it rarely. Sign day to day with a second key that the long-term key certifies. Losing the day-to-day device then needs only a new certificate.
- **Planned rotation.** Replace keys on a schedule, so that no single key has to live forever.

Keeping your signing working if a device fails is your responsibility. We recommend buying TectroSigner PQ devices in pairs.

## Two or more devices, no single point of failure

A device can be lost, broken, stolen or misused. If it is the only one that can sign your releases, you can no longer ship updates, and you may have to replace the key in every product that is already out. The answer is to use more than one device, each with its own key. This section shows how, for signing firmware.

**1. Make a key on each device.** Device A and device B each have their own device key file. Make a key in slot 0 of each (it asks for the admin PIN) and save the signing public keys:

```
tsigner -o signing-key-A.pub device-A.pub keygen 0 "release A"
tsigner -o signing-key-B.pub device-B.pub keygen 0 "release B"
```

The signing public keys are not secret. The device key files are, see [device-key-file.md](device-key-file.md#two-kinds-of-key-files).

**2. Trust both keys in the product.** Build `signing-key-A.pub` and `signing-key-B.pub` into the firmware or the bootloader, and make it accept an update that is signed by either key. If the bootloader checks a hash that is fused into hardware, fuse the hash of both keys, see [Keys never leave the device](#keys-never-leave-the-device).

**3. Sign with A, keep B ready.** Sign your releases with device A (it asks for the user PIN):

```
tsigner -o firmware-2.4.0.sig device-A.pub sign 0 firmware-2.4.0.bin
```

Keep device B in a separate safe place, for example another building. Test it once, so that you know it works before you need it:

```
tsigner -o test.sig device-B.pub sign 0 test.txt
tsigner verify signing-key-B.pub test.txt test.sig
```

If you want, sign every release with both devices and ship both signatures. The product then accepts the update when either signature is good. You then see at once if device B has stopped working.

**4. Use more devices for a serious project.** Three or more devices work the same way. Keep each one in a different place, and let the product trust all of their keys.

### Why independent keys beat a copy of one key

Suppose a key is compromised. For example the device was stolen together with its PIN, or somebody with access misused it. With two devices you release a firmware that is signed by device B and that stops trusting the key of device A. From then on you sign with device B alone. Once a product has installed that update, the attacker cannot sign anything that it accepts. Products that have not installed it yet still trust the key of device A, so ship that update quickly.

A second device that holds a copy of the same key would not help. It would be compromised together with the first one. TectroSigner PQ cannot copy a key in any case, so every key that you make lives in one device only.

The protection comes from the number of devices, not the number of keys. All keys on one device share the same PINs and the same fate, so ten keys on one device are still one point of failure. An ordinary HSM can back up its keys to a second HSM, but then an attacker who gets into either HSM gets every key. An HSM owner can avoid this by choosing independent keys with no backups. TectroSigner PQ guarantees it, because its keys cannot be copied, so nobody can weaken this protection by accident.

### Sign a small manifest instead of the archive

If you sign the archive itself, a small product has to read the whole archive before it knows that it can trust it. Instead you can sign a small text file, the manifest, that holds the SHA-512 of the release archive, the version and the model:

```
printf 'version 2.4.0\nmodel ACME-100\nsha512 %s\n' "$(sha512sum firmware-2.4.0.tar.gz | cut -d ' ' -f 1)" > manifest.txt
tsigner -o manifest.sig device-A.pub sign 0 manifest.txt
```

On macOS use `shasum -a 512` in place of `sha512sum`. The product verifies `manifest.txt` with `manifest.sig` first, and then checks that the SHA-512 of the archive is the one in the manifest and that the version and the model are right. Only then does it extract the archive. Signing the model and the version as well stops somebody from passing an old or a foreign release as a new one.

The version is also what makes a rollback check possible. The product must refuse a release with a lower version than the one it runs, because an old release could still trust the compromised key. Since the version is signed in the manifest, nobody can change it without breaking the signature.

## The software

| Part | What it is |
|---|---|
| `libtectrosigner` | A C++17 library. It finds the device, makes the session and has one function for every command. It has no screen output, no prompts and no global state. |
| `tsigner` | A command-line tool on the library. It has every command of the device, reads secrets safely and prints what happened. See [tsigner.md](tsigner.md). |
| `libtectrosigner-pkcs11` | A PKCS#11 module on the library, so programs such as OpenSSL and `pkcs11-tool` can use the device. See [pkcs11.md](pkcs11.md). |

All three need OpenSSL 3.5 or later, which has the post-quantum algorithms. You build the software from source, and the build can link OpenSSL statically, so the programs do not depend on the OpenSSL of the system. How to get OpenSSL 3.5 or later on each system is in [building.md](building.md).

`tsigner verify` checks a signature without a device. It uses OpenSSL ML-DSA-87, so anyone with the signing public key of a slot can check the signatures.

## Supported systems

| System | Port lookup |
|---|---|
| macOS 11 or later (Apple silicon and Intel) | automatic |
| Linux x86_64 and 64-bit ARM (for example a Raspberry Pi with a 64-bit system) | automatic |
| FreeBSD amd64 | automatic, or `-p /dev/cuaU0` |
| Windows 11 x64 | automatic, or `-p COM5` |

## License

The software in this repository is licensed under the Apache License 2.0, see `LICENSE`.
