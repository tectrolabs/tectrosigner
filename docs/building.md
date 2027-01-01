# Building from source

This repository is source code only. There are no ready-built programs, you build them. To get the sources:

```
git clone https://github.com/tectrolabs/tectrosigner.git
cd tectrosigner
```

You need:

- a C++17 compiler (a current Apple Clang, Clang or GCC),
- CMake 3.16 or later,
- Perl and a download tool (`curl`) if you have to build OpenSSL yourself,
- **OpenSSL 3.5 or later, with its headers.** Older versions have no ML-KEM and no ML-DSA, so they cannot be used.

The sources of this repository build the library `libtectrosigner`, the program `tsigner`, the example `sign_file` and the tests. No device is needed to build or to run the tests.

## The short version

```
cmake -S . -B build -DOPENSSL_ROOT_DIR=/path/to/openssl-3.5
cmake --build build
ctest --test-dir build
build/tsigner -V
```

CMake checks the OpenSSL version twice, once by its version number and once by compiling a test against the headers it will use. If OpenSSL is older than 3.5 it stops with a message like this:

```
TectroSigner needs OpenSSL 3.5.0 or later, but CMake found 3.0.13 in /usr/include.
Older versions have no ML-KEM and no ML-DSA. Install OpenSSL 3.5 or later and point CMake at it:
  cmake -DOPENSSL_ROOT_DIR=/path/to/openssl-3.5 ...
```

When you change the OpenSSL that you point at, delete the build folder, because CMake remembers the first one it found.

## Options

| Option | Default | Meaning |
|---|---|---|
| `-DOPENSSL_ROOT_DIR=<dir>` | system | The OpenSSL to use. The folder that has `include` and `lib` |
| `-DTECTROSIGNER_STATIC_OPENSSL=ON` | OFF | Link OpenSSL statically. The program then runs on systems that have no OpenSSL or an older one. Needs `libcrypto.a` |
| `-DTECTROSIGNER_BUILD_TOOLS=OFF` | ON | Build only the library, without `tsigner` and the example |
| `-DTECTROSIGNER_BUILD_TESTS=OFF` | ON | Do not build the tests |
| `-DTECTROSIGNER_BUILD_PKCS11=OFF` | ON | Do not build the PKCS#11 module (see [pkcs11.md](pkcs11.md)) |
| `-DCMAKE_BUILD_TYPE=Debug` | Release | The build type |
| `-DTECTROSIGNER_STATIC_PROGRAMS=ON` | OFF | Link `tsigner` as a fully static program (FreeBSD). A static program is not position independent and has no read only relocation table, so it **gives up ASLR and RELRO**, see Hardening below |

## Hardening

The build switches on the protections of the compiler and the linker that make memory errors harder to exploit, wherever your toolchain accepts them. CMake tries each option first, so an unusual toolchain still builds, and the line `Hardening:` of the configure output says what was used.

| Protection | Where |
|---|---|
| `-fstack-protector-strong` | every system that accepts it |
| `-fstack-clash-protection` | where the compiler supports it (not the compiler of Apple) |
| `-fcf-protection` | x86 systems that are not Apple |
| `-D_FORTIFY_SOURCE=3`, or 2 where the toolchain has no level 3 | the optimized builds (the Release default), not Debug |
| `-Wformat -Wformat-security` | every system that accepts them |
| position independent programs (`-fPIE` and `-pie`, so ASLR works) | every system that supports them |
| `-Wl,-z,relro,-z,now` (a read only relocation table, immediate binding) | ELF systems: Linux and FreeBSD |

`-DTECTROSIGNER_STATIC_PROGRAMS=ON` links `tsigner` as a static program, and a static program gives up ASLR and RELRO. Use it only where you need it (FreeBSD release builds), and keep the default everywhere else.

## Installing

`cmake --install` copies `tsigner`, the library, its headers and the PKCS#11 module. It installs:

- `bin/tsigner`
- `lib/libtectrosigner.a`
- the PKCS#11 module, `lib/libtectrosigner-pkcs11.dylib`, `.so` or `tectrosigner-pkcs11.dll` (not when you configured with `-DTECTROSIGNER_BUILD_PKCS11=OFF`)
- the 10 headers under `include/tectrosigner/`

The default prefix is `/usr/local`, which needs `sudo`:

```
sudo cmake --install build
```

To install somewhere else, give a prefix. A folder that you own needs no `sudo`:

```
cmake --install build --prefix ~/tectrosigner-install
```

A program of your own then builds against the installed headers and library (`-I<prefix>/include`, `<prefix>/lib/libtectrosigner.a` and OpenSSL 3.5 or later), see [library.md](library.md). You can also use this repository as a subfolder of your own project instead.

To copy the module by hand instead, see [pkcs11.md](pkcs11.md).

## Getting OpenSSL 3.5 if your system has an older one

Check what you have with `openssl version`. Many long-term-support systems still have 3.0. You do not need to replace it. Build 3.5 into your own folder and point CMake at it. Only the static library is needed, so this takes a few minutes.

Download the source release from the OpenSSL project and check its SHA-256 against the value that is published next to it:

```
curl -LO https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz
curl -LO https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz.sha256
sha256sum -c openssl-3.5.10.tar.gz.sha256        # on macOS: shasum -a 256 -c openssl-3.5.10.tar.gz.sha256
```

Any newer 3.5.x release works as well, only the file names change. Then build and install it into `~/openssl-3.5`:

```
tar xzf openssl-3.5.10.tar.gz
cd openssl-3.5.10
./config --prefix=$HOME/openssl-3.5 --libdir=lib no-shared no-dso no-apps no-tests no-docs -fPIC
make -j4 build_libs
make install_dev
```

and build the host software against it, linking it statically:

```
cmake -S . -B build -DOPENSSL_ROOT_DIR=$HOME/openssl-3.5 -DTECTROSIGNER_STATIC_OPENSSL=ON
cmake --build build
```

## The PKCS#11 module

The build makes the module as well (`libtectrosigner-pkcs11.so`, `.dylib` or `.dll` in the `pkcs11` folder of the build folder). With `-DTECTROSIGNER_STATIC_OPENSSL=ON` OpenSSL is inside the module, and only the three functions of the PKCS#11 interface are visible from outside. Build OpenSSL with `-fPIC` for that, as in the recipe above, because it is linked into a shared library. The library works in a private OpenSSL context, so a module with a shared OpenSSL also works inside programs that have their own OpenSSL and providers, but the static build is the one that has nothing to do with the OpenSSL of the system.

## macOS

Install the command line tools (they have Apple Clang) and CMake. Homebrew has OpenSSL 3, and a current Homebrew builds it as 3.5 or later, but check the version:

```
xcode-select --install
brew install cmake openssl@3
$(brew --prefix openssl@3)/bin/openssl version
```

If that prints 3.5 or later:

```
cmake -S . -B build -DOPENSSL_ROOT_DIR=$(brew --prefix openssl@3)
cmake --build build
ctest --test-dir build
```

If it prints an older version, build OpenSSL 3.5 as shown above. For a program that also runs on Macs without Homebrew, link OpenSSL statically (`-DTECTROSIGNER_STATIC_OPENSSL=ON`, with the OpenSSL that you built). To make one file for both Apple silicon and Intel, build once per architecture (`-DCMAKE_OSX_ARCHITECTURES=arm64` and `x86_64`, each with an OpenSSL built for that architecture) and join the two programs with `lipo -create`. Check the result with `otool -L tsigner`, which must list only system libraries.

## Linux: Ubuntu, Debian and Raspberry Pi OS

Install the compiler and the tools. GCC 11, as on Ubuntu 22.04, is the oldest supported compiler:

```
sudo apt update
sudo apt install build-essential cmake perl curl git
```

OpenSSL 3.5 is in the distribution only on the newest releases: Debian 13 and Ubuntu 25.10 (and the Raspberry Pi OS releases based on Debian 13) have it. Check with `apt policy libssl-dev`. If it shows 3.5 or later:

```
sudo apt install libssl-dev
cmake -S . -B build
cmake --build build
ctest --test-dir build
```

Ubuntu 22.04 and 24.04 and Debian 12 (and the Raspberry Pi OS releases based on it) have OpenSSL 3.0. Do not replace it. Build 3.5 into your own folder as shown above and build with `-DOPENSSL_ROOT_DIR`. For a program that depends on nothing but glibc, link OpenSSL and the C++ runtime statically:

```
cmake -S . -B build -DOPENSSL_ROOT_DIR=$HOME/openssl-3.5 -DTECTROSIGNER_STATIC_OPENSSL=ON \
  -DCMAKE_EXE_LINKER_FLAGS="-static-libstdc++ -static-libgcc"
cmake --build build
ldd build/tsigner
```

A program that you want to run on other systems should be built on the oldest system you want to support, because it runs on the glibc of that system and on newer ones, but not on older ones. Use the 64-bit Raspberry Pi OS on a Raspberry Pi (`uname -m` prints `aarch64`).

Fedora:

```
sudo dnf install gcc-c++ cmake perl make curl git
```

The access to the USB port (the group `dialout` and the udev rule) is in [installing.md](installing.md).

## FreeBSD

```
pkg install cmake perl5 gmake git
```

The compiler of the base system (Clang) is enough. FreeBSD 14 has OpenSSL 3.0 in the base system, which is too old. Look for a package of OpenSSL 3.5 or later with `pkg search openssl` (the ports collection has had one as `security/openssl35`, and the name may have changed since, so check the version it installs). It installs under `/usr/local`:

```
cmake -S . -B build -DOPENSSL_ROOT_DIR=/usr/local
cmake --build build
ctest --test-dir build
```

If you find no package, build OpenSSL 3.5 as shown above (use `gmake` in place of `make`) and point `-DOPENSSL_ROOT_DIR` at it. Add `-DTECTROSIGNER_STATIC_OPENSSL=ON` to link it statically. `tsigner` finds the device port by itself, and `-p /dev/cuaU0` names it yourself. Your user must be in the group `dialer`, see [installing.md](installing.md).

To link `tsigner` fully static on FreeBSD add `-DTECTROSIGNER_STATIC_PROGRAMS=ON`. The PKCS#11 module and the test programs are never fully static, because a static program cannot load a module.

## Windows

The Windows program is built with MinGW-w64 (GCC) and runs on Windows 11. Building inside MSYS2 uses the same compiler. Other compilers, such as Visual C++, are not supported. The steps below start from a PC with nothing installed.

1. Install MSYS2 from <https://www.msys2.org>, or in a terminal with `winget install --id MSYS2.MSYS2 -e`.

2. Open the "MSYS2 MINGW64" shell from the Start menu. From `cmd`, or over SSH, start it with `C:\msys64\msys2_shell.cmd -mingw64 -defterm -no-start -here`. Run every command below in that shell. `pacman`, `cmake` and `ctest` work only there, not in `cmd` or PowerShell.

3. Update MSYS2 first. Over SSH the first start does not set up the package keys, so run these two commands before the update:

   ```
   pacman-key --init
   pacman-key --populate msys2
   ```

   Then run `pacman -Syu`. It closes the shell when it is done, so open the shell again and run `pacman -Syu` a second time.

4. Install the tools:

   ```
   pacman -S --needed git make perl curl mingw-w64-x86_64-gcc mingw-w64-x86_64-cmake mingw-w64-x86_64-ninja
   ```

5. Get OpenSSL 3.5 or later. MSYS2 has a package of it. Install it and check the version with `pacman -Si`:

   ```
   pacman -S --needed mingw-w64-x86_64-openssl
   pacman -Si mingw-w64-x86_64-openssl | grep Version
   ```

   If the version is 3.5 or later, configure the build with the package:

   ```
   cmake -S . -B build -G Ninja -DOPENSSL_ROOT_DIR=/mingw64 \
     -DTECTROSIGNER_STATIC_OPENSSL=ON -DCMAKE_EXE_LINKER_FLAGS=-static
   ```

   If the version is older, build OpenSSL 3.5 with the MinGW target instead. The commands are those of the Unix recipe, with `./Configure mingw64` in place of `./config`. Always put `$HOME` in double quotes, because a user name with a space (such as "Jane Smith") splits the path in two:

   ```
   ./Configure mingw64 --prefix="$HOME/openssl-3.5" --libdir=lib no-shared no-dso no-apps no-tests no-docs
   make -j4 build_libs
   make install_dev
   ```

   and configure the build with it:

   ```
   cmake -S . -B build -G Ninja -DOPENSSL_ROOT_DIR="$(cygpath -m "$HOME/openssl-3.5")" \
     -DTECTROSIGNER_STATIC_OPENSSL=ON -DCMAKE_EXE_LINKER_FLAGS=-static
   ```

   Without the quotes `cygpath` prints two lines, and CMake warns that `OPENSSL_ROOT_DIR contained a newline`.

6. Build, run the tests and check the program:

   ```
   cmake --build build
   ctest --test-dir build
   ./build/tsigner.exe -V
   ```

   On Windows the command line tests (`cli`) are not built, the others run.

7. Only the static build (`-DTECTROSIGNER_STATIC_OPENSSL=ON -DCMAKE_EXE_LINKER_FLAGS=-static`) runs from a normal `cmd` window or from the Explorer. It has no DLLs of its own, only the ones that every Windows 11 has. A build without the static options needs `C:\msys64\mingw64\bin` on the `PATH`. Without it `tsigner.exe` ends at once with no message and the exit code -1073741515, which means that a DLL was not found.

8. Keep the device key file in a folder under `%USERPROFILE%`, for example `%USERPROFILE%\tectrosigner`. Those folders are private by default. A folder that you made under `C:\` (such as `C:\tools`) can be changed by all users, so `tsigner` and the PKCS#11 module refuse a key file in it. See [installing.md](installing.md).

The device needs no driver, see [installing.md](installing.md).

## Tests

`ctest --test-dir build` runs the tests. They use a built-in model of the device and need no hardware. They cover the cryptography against known answers, the framing and session, every command, the output of `tsigner` and the port lookup.
