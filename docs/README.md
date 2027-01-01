# TectroSigner PQ host software: documentation

This folder documents `tsigner`, the command-line tool, and `libtectrosigner`, the C++ library that it is built on. More about the product: <https://tectrolabs.com>

| Page | What it covers |
|---|---|
| [overview.md](overview.md) | What the device and the library are, and what they can do |
| [building.md](building.md) | Building from source on macOS, Linux (Ubuntu, Debian, Raspberry Pi OS), FreeBSD and Windows: the compiler, CMake and OpenSSL 3.5 or later |
| [installing.md](installing.md) | Installing what you built, and the access to the USB port on each system |
| [device-key-file.md](device-key-file.md) | The device key file (`device.pub`), the serial and how a device is found |
| [secrets-and-roles.md](secrets-and-roles.md) | The user PIN, the admin PIN and the reset code, blocking, unblocking and factory reset |
| [tsigner.md](tsigner.md) | Every option and command of `tsigner`, with examples and expected output |
| [random-data.md](random-data.md) | `entropy`, `noise` and `stream`, and how to use them for compliance testing |
| [status-codes.md](status-codes.md) | Every status code with its text and what to do |
| [pkcs11.md](pkcs11.md) | The PKCS#11 module, setup guide: installing, configuration, signing and verifying with `pkcs11-tool` and OpenSSL (also standard CMS signatures), troubleshooting |
| [pkcs11-reference.md](pkcs11-reference.md) | The PKCS#11 module, reference: sessions and login, the key objects, the mechanism, what is refused, the errors |
| [contributing.md](contributing.md) | The style guide: comments, API documentation, naming, formatting, tests and docs |
| [library.md](library.md) | Using `libtectrosigner` in your own program, with an example that signs a file |

The example program of `library.md` is in [examples/sign_file.cpp](examples/sign_file.cpp). It is built together with `tsigner`.
