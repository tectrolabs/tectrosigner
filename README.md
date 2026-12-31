# TectroSigner host library and client

`libtectrosigner` is a C++17 library for the TectroSigner PQ USB signing device. `tsigner` is a command-line tool built on it. More about the product: <https://tectrolabs.com>

## Build

This repository is source code only, there are no ready-built programs. Complete build instructions for macOS, Linux (Ubuntu, Debian, Raspberry Pi OS), FreeBSD and Windows, including how to get OpenSSL 3.5 or later, are in [docs/building.md](docs/building.md).

OpenSSL 3.5 or later is required, with its headers. CMake stops with a message if the version is older.

```
cmake -S . -B build -DOPENSSL_ROOT_DIR=/path/to/openssl-3.5
cmake --build build
ctest --test-dir build
build/tsigner -V
```

`-DTECTROSIGNER_STATIC_OPENSSL=ON` links OpenSSL statically, so the binary runs on systems with an older OpenSSL.

## tsigner

```
tsigner [-q] [-V] [-p port] [-o file] [-n count] [-b bytes] [-f secretfile] [-y] [-A] <device.pub> <command> [arguments]
tsigner -l
```

Commands: `info health entropy noise noise1 noise2 stream init login logout list pubkey keygen label delete sign passwd unblock factory-reset`,
and `tsigner verify <pub> <file> <sig>` without a device. Run `tsigner` without arguments for the full usage text.

```
tsigner -l                                            the devices on USB
tsigner device.pub info                               state, protection and flags, checks the serial
tsigner -b 1M -o random.bin device.pub entropy        exactly 1,048,576 bytes (1000000 is 1,000,000)
tsigner device.pub stream | some_test_program         entropy without end, until the pipe closes or Ctrl-C
```

Secrets are never taken from the command line. They are read from the terminal without echo, or with `-f` from a private file
(chmod 600, three lines: user PIN, admin PIN, reset code).

The device key file (`device.pub`) is private too: keep it to yourself. A key made in a slot never leaves the device, so plan for a lost or broken device, see [Keys never leave the device](docs/overview.md#keys-never-leave-the-device).

## Documentation

The documentation is in [docs/](docs/README.md): building from source, installing what you built, the device key file, secrets and roles, every `tsigner` command, random data and compliance testing, status codes, the PKCS#11 module (a setup guide and a reference), and using the library with an example.

## Security

To report a vulnerability, read [SECURITY.md](SECURITY.md). Please write to contact@tectrolabs.com and do not open a public issue.

## License

Apache License 2.0, see `LICENSE`. The file `NOTICE` names the third party file that the source includes.
